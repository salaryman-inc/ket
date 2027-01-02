//! Stateful model-checking and property-based witness probes, counterexample trace parsers,
//! and closed-loop deterministic Layer-1 regression witness generation.

use crate::cache::{
    config_and_asset_digest_checked, graph_nondeterminism_reason, sandbox_policy_bypass_reason,
    verifier_fingerprint_for_probe_checked, CacheLookupResult, CachedVerificationPayload,
    DeterminismTier, NonDeterminismPolicy, VerificationCache, VerificationCacheKey,
};
use crate::sandbox::{run_sandboxed_witness_with_policy, SandboxPolicy, WitnessExecOutput};
use ket_core::{
    CheckDeterminismClass, CounterexampleStep, CounterexampleTrace, EvidenceDecision,
    EvidenceOutcome, EvidenceReason, NodeId, SemanticGraph, Witness, WitnessResult,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

const MAX_RAW_EXCERPT_BYTES: usize = 2048;
const PROBE_CONFIG_MARKERS: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "tsconfig.json",
];

const fn default_true() -> bool {
    true
}

/// Supported stateful model-checker and property-based test runner kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeRunnerKind {
    Quint,
    Tla,
    #[serde(alias = "fast_check", alias = "fastCheck")]
    FastCheck,
    Hypothesis,
    Proptest,
    Kani,
    BloodModel,
    BloodProperty,
    Json,
    Command,
}

impl ProbeRunnerKind {
    pub(crate) const fn blood(self) -> bool {
        matches!(self, Self::BloodModel | Self::BloodProperty)
    }

    /// Canonical kebab-case identifier for serialized traces and probe metadata.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quint => "quint",
            Self::Tla => "tla",
            Self::FastCheck => "fast-check",
            Self::Hypothesis => "hypothesis",
            Self::Proptest => "proptest",
            Self::BloodModel => "blood-model",
            Self::BloodProperty => "blood-property",
            Self::Kani => "kani",
            Self::Json => "json",
            Self::Command => "command",
        }
    }
}

/// Declarative configuration for a stateful model-checking or property-based probe in `.ket/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BehavioralProbeConfig {
    pub id: String,
    pub kind: ProbeRunnerKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(
        default,
        alias = "timeout_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    #[serde(
        default,
        alias = "max_examples",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_examples: Option<u64>,
    #[serde(
        default,
        alias = "max_steps",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_steps: Option<u64>,
    #[serde(
        default,
        alias = "target_paths",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub target_paths: Vec<String>,
    #[serde(
        default,
        alias = "spec_files",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub spec_files: Vec<String>,
    #[serde(
        default = "default_true",
        alias = "run_as_background_probe"
    )]
    pub run_as_background_probe: bool,
    #[serde(
        default,
        alias = "require_on_integrate_tracks",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub require_on_integrate_tracks: Vec<String>,
    #[serde(default, alias = "allow_cache")]
    pub allow_cache: bool,
}

impl Default for BehavioralProbeConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: ProbeRunnerKind::Command,
            command: Vec::new(),
            timeout_ms: None,
            seed: None,
            max_examples: None,
            max_steps: None,
            target_paths: Vec::new(),
            spec_files: Vec::new(),
            run_as_background_probe: true,
            require_on_integrate_tracks: Vec::new(),
            allow_cache: false,
        }
    }
}

impl BehavioralProbeConfig {
    /// Returns `true` if this probe must pass synchronously before integrating into `track`.
    pub fn requires_on_integrate(&self, track: &str) -> bool {
        self.require_on_integrate_tracks
            .iter()
            .any(|configured| configured == "*" || configured == track)
    }

    /// Resolve effective wall-clock timeout, bounded to 100ms..=3600s.
    pub fn effective_timeout(&self, fallback: Duration) -> Duration {
        self.timeout_ms.map_or(fallback, |ms| {
            Duration::from_millis(ms.clamp(100, 3_600_000))
        })
    }

    /// Build the command argv to execute inside the sandbox, expanding placeholders or using
    /// runner defaults when `command` is omitted.
    pub fn resolved_command(&self) -> Result<Vec<String>, String> {
        if self.kind.blood() {
            return crate::blood::probe(self);
        }
        if !self.command.is_empty() {
            if self.command[0].is_empty() {
                return Err(format!("Behavioral probe '{}' has empty executable", self.id));
            }
            let first_spec = self.spec_files.first().map_or("", String::as_str);
            let all_specs = self.spec_files.join(",");
            let seed_str = self.seed.map_or_default(|s| s.to_string());
            let examples_str = self.max_examples.map_or_default(|m| m.to_string());
            let steps_str = self.max_steps.map_or_default(|m| m.to_string());
            let expanded = self
                .command
                .iter()
                .map(|arg| {
                    arg.replace("{seed}", &seed_str)
                        .replace("{maxExamples}", &examples_str)
                        .replace("{maxSteps}", &steps_str)
                        .replace("{specFile}", first_spec)
                        .replace("{specFiles}", &all_specs)
                })
                .collect();
            return Ok(expanded);
        }

        let mut argv = match self.kind {
            ProbeRunnerKind::BloodModel | ProbeRunnerKind::BloodProperty => unreachable!(),
            ProbeRunnerKind::Quint => {
                let mut cmd = vec!["quint".to_string(), "run".to_string()];
                if let Some(seed) = self.seed {
                    cmd.push(format!("--seed={seed}"));
                }
                if let Some(steps) = self.max_steps {
                    cmd.push(format!("--max-steps={steps}"));
                }
                if let Some(samples) = self.max_examples {
                    cmd.push(format!("--max-samples={samples}"));
                }
                cmd.extend(self.spec_files.iter().cloned());
                cmd
            }
            ProbeRunnerKind::Tla => {
                let mut cmd = vec!["tlc".to_string()];
                if let Some(steps) = self.max_steps {
                    cmd.push("-depth".to_string());
                    cmd.push(steps.to_string());
                }
                if let Some(seed) = self.seed {
                    cmd.push("-seed".to_string());
                    cmd.push(seed.to_string());
                }
                cmd.extend(self.spec_files.iter().cloned());
                cmd
            }
            ProbeRunnerKind::FastCheck => {
                let mut cmd = vec![
                    "npx".to_string(),
                    "--no-install".to_string(),
                    "vitest".to_string(),
                    "run".to_string(),
                ];
                cmd.extend(self.spec_files.iter().cloned());
                cmd
            }
            ProbeRunnerKind::Hypothesis => {
                let mut cmd = vec!["pytest".to_string()];
                if let Some(seed) = self.seed {
                    cmd.push(format!("--hypothesis-seed={seed}"));
                }
                cmd.extend(self.spec_files.iter().cloned());
                cmd
            }
            ProbeRunnerKind::Proptest => {
                vec!["cargo".to_string(), "test".to_string(), "--offline".to_string()]
            }
            ProbeRunnerKind::Kani => {
                vec!["cargo".to_string(), "kani".to_string()]
            }
            ProbeRunnerKind::Json | ProbeRunnerKind::Command => {
                return Err(format!(
                    "Behavioral probe '{}' of kind '{}' requires a non-empty command",
                    self.id,
                    self.kind.as_str()
                ));
            }
        };

        if argv.is_empty() || argv[0].is_empty() {
            return Err(format!("Behavioral probe '{}' resolved to an empty command", self.id));
        }
        if matches!(self.kind, ProbeRunnerKind::Quint | ProbeRunnerKind::Tla)
            && self.spec_files.is_empty()
        {
            return Err(format!(
                "Behavioral probe '{}' of kind '{}' requires command or specFiles",
                self.id,
                self.kind.as_str()
            ));
        }
        if self.kind == ProbeRunnerKind::Proptest && !self.spec_files.is_empty() {
            argv.extend(self.spec_files.iter().cloned());
        }
        Ok(argv)
    }

    /// Build a sandbox policy enriched with scrubbed-safe probe configuration variables.
    pub fn sandbox_policy(&self, base: &SandboxPolicy, fallback_timeout: Duration) -> SandboxPolicy {
        let mut policy = base
            .clone()
            .with_timeout(self.effective_timeout(fallback_timeout))
            .with_extra_env("KET_PROBE_ID", &self.id)
            .with_extra_env("KET_PROBE_KIND", self.kind.as_str());
        if let Some(seed) = self.seed {
            let s = seed.to_string();
            policy = policy.with_extra_env("KET_PROBE_SEED", &s);
            if self.kind == ProbeRunnerKind::FastCheck {
                policy = policy.with_extra_env("FC_SEED", &s);
            }
        }
        if let Some(max_examples) = self.max_examples {
            let m = max_examples.to_string();
            policy = policy.with_extra_env("KET_PROBE_MAX_EXAMPLES", &m);
            if self.kind == ProbeRunnerKind::Proptest {
                policy = policy.with_extra_env("PROPTEST_CASES", &m);
            }
        }
        if let Some(max_steps) = self.max_steps {
            policy = policy.with_extra_env("KET_PROBE_MAX_STEPS", max_steps.to_string());
        }
        if !self.spec_files.is_empty() {
            policy = policy.with_extra_env("KET_PROBE_SPEC_FILES", self.spec_files.join(","));
        }
        if !self.target_paths.is_empty() {
            policy = policy.with_extra_env("KET_PROBE_TARGET_PATHS", self.target_paths.join(","));
        }
        policy
    }
}

/// Structured failure emitted by a Loop-2 behavioral probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFailure {
    pub probe_id: String,
    pub reason: String,
    pub counterexample: Option<CounterexampleTrace>,
    pub is_structured_probe: bool,
}

fn normalize_rel(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_string()
}

/// Resolve configured `target_paths` and `spec_files` to matching node IDs in `graph`.
pub fn resolve_probe_target_nodes(
    graph: &SemanticGraph,
    probe: &BehavioralProbeConfig,
) -> Vec<NodeId> {
    let mut targets = BTreeSet::new();
    let wanted: Vec<String> = probe
        .target_paths
        .iter()
        .map(|p| normalize_rel(p))
        .collect();
    if !wanted.is_empty() {
        for node in graph.nodes.values() {
            let fp = node.file_path.as_deref().map_or_default(normalize_rel);
            let name = normalize_rel(&node.name);
            let sym = format!("{}::{}", node.module, node.name);
            if wanted.iter().any(|w| {
                w == &node.id
                    || w == &sym
                    || (!fp.is_empty() && (fp == *w || fp.ends_with(&format!("/{w}"))))
                    || name == *w
            }) {
                targets.insert(node.id.clone());
            }
        }
    }
    targets.into_iter().collect()
}

fn truncate_excerpt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_RAW_EXCERPT_BYTES {
        return Some(trimmed.to_string());
    }
    let mut end = MAX_RAW_EXCERPT_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}...", &trimmed[..end]))
}

fn combine_output(stdout: &str, stderr: &str) -> String {
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.trim().to_string(),
        (true, false) => stderr.trim().to_string(),
        (false, false) => format!("{}\n{}", stdout.trim(), stderr.trim()),
    }
}

fn parse_json_value(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() {
            return Some(v);
        }
    }
    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if candidate.starts_with('{') && candidate.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(candidate) {
                if v.is_object() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn json_str(obj: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(s) = val.as_str() {
                if !s.trim().is_empty() {
                    return Some(s.trim().to_string());
                }
            } else if val.is_number() || val.is_boolean() || val.is_array() || val.is_object() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn parse_json_steps(obj: &Value) -> Vec<CounterexampleStep> {
    let Some(arr) = obj
        .get("steps")
        .or_else(|| obj.get("trace"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .enumerate()
        .map(|(idx, item)| {
            if let Some(s) = item.as_str() {
                CounterexampleStep {
                    step: idx,
                    action: None,
                    state: s.to_string(),
                }
            } else {
                let step = item
                    .get("step")
                    .or_else(|| item.get("index"))
                    .and_then(Value::as_u64)
                    .map_or(idx, |n| n as usize);
                let action = json_str(item, &["action", "transition", "event", "command"]);
                let state = json_str(item, &["state", "values", "snapshot", "detail"])
                    .unwrap_or_else(|| item.to_string());
                CounterexampleStep {
                    step,
                    action,
                    state,
                }
            }
        })
        .collect()
}

fn parse_json_counterexample(
    kind: ProbeRunnerKind,
    stdout: &str,
    stderr: &str,
) -> Option<CounterexampleTrace> {
    let root = parse_json_value(stdout).or_else(|| parse_json_value(stderr))?;
    let ce = root.get("counterexample").unwrap_or(&root);
    let runner_kind = json_str(ce, &["runnerKind", "runner_kind", "runner"])
        .or_else(|| json_str(&root, &["runnerKind", "runner_kind", "runner"]))
        .unwrap_or_else(|| kind.as_str().to_string());
    let property_name = json_str(ce, &["propertyName", "property_name", "property", "name"])
        .or_else(|| json_str(&root, &["propertyName", "property_name", "property"]));
    let seed = json_str(ce, &["seed"]).or_else(|| json_str(&root, &["seed"]));
    let minimal_input = json_str(
        ce,
        &[
            "minimalInput",
            "minimal_input",
            "input",
            "example",
            "falsifyingExample",
        ],
    );
    let steps = parse_json_steps(ce);
    let shrunk = ce
        .get("shrunk")
        .or_else(|| root.get("shrunk"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| minimal_input.is_some() || !steps.is_empty());
    let invariant_violated = json_str(
        ce,
        &[
            "invariantViolated",
            "invariant_violated",
            "invariant",
            "error",
            "violation",
        ],
    )
    .or_else(|| json_str(&root, &["invariantViolated", "invariant_violated", "error"]));
    let replay_code = json_str(
        ce,
        &["replayCode", "replay_code", "regressionCode", "regression_code"],
    )
    .or_else(|| {
        json_str(
            &root,
            &["replayCode", "replay_code", "regressionCode", "regression_code"],
        )
    });
    let spec_file = json_str(ce, &["specFile", "spec_file"])
        .or_else(|| json_str(&root, &["specFile", "spec_file"]));
    let target_nodes = ce
        .get("targetNodes")
        .or_else(|| ce.get("target_nodes"))
        .or_else(|| root.get("targetNodes"))
        .or_else(|| root.get("target_nodes"))
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        });
    let combined = combine_output(stdout, stderr);
    Some(CounterexampleTrace {
        runner_kind,
        probe_id: None,
        property_name,
        seed,
        minimal_input,
        steps,
        shrunk,
        invariant_violated,
        spec_file,
        target_nodes,
        replay_code,
        raw_excerpt: truncate_excerpt(&combined),
    })
}

fn extract_after_marker(text: &str, marker: &str) -> Option<String> {
    let idx = text.find(marker)?;
    let rest = text[idx + marker.len()..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ')' | ']' | '}' | ';' | '\'' | '"'))
        .collect();
    (!token.is_empty()).then_some(token)
}

fn parse_quint_or_tla(kind: ProbeRunnerKind, combined: &str) -> CounterexampleTrace {
    let mut steps: Vec<CounterexampleStep> = Vec::new();
    let mut invariant_violated: Option<String> = None;
    let mut property_name: Option<String> = None;
    let mut seed = extract_after_marker(combined, "--seed=")
        .or_else(|| extract_after_marker(combined, "--seed "))
        .or_else(|| extract_after_marker(combined, "-seed "))
        .or_else(|| extract_after_marker(combined, "seed="));

    let lines: Vec<&str> = combined.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.contains("Invariant") && line.contains("violated") {
            invariant_violated = Some(line.trim_start_matches("Error:").trim().to_string());
            if let Some(after_inv) = line.split("Invariant").nth(1) {
                if let Some(name) = after_inv.split_whitespace().next() {
                    property_name.get_or_insert_with(|| name.trim_matches([':', '"', '\'']).to_string());
                }
            }
        } else if line.contains("[violation]") {
            invariant_violated = Some(line.to_string());
            if let Some(after) = line.split("invariant").nth(1).or_else(|| line.split("property").nth(1)) {
                if let Some(name) = after.split_whitespace().next() {
                    property_name.get_or_insert_with(|| name.trim_matches([':', '"', '\'', '.']).to_string());
                }
            }
        } else if seed.is_none() && line.to_ascii_lowercase().contains("seed:") {
            seed = extract_after_marker(line, "seed:");
        }

        if let Some(rest) = line.strip_prefix("[State ") {
            if let Some((num_str, tail)) = rest.split_once(']') {
                if let Ok(step_idx) = num_str.trim().parse::<usize>() {
                    let mut action = None;
                    let mut state_parts = Vec::new();
                    let after_bracket = tail.trim();
                    if !after_bracket.is_empty() {
                        state_parts.push(after_bracket.to_string());
                    }
                    i += 1;
                    while i < lines.len() {
                        let next_trim = lines[i].trim();
                        if next_trim.starts_with("[State ")
                            || next_trim.starts_with("[violation]")
                            || next_trim.starts_with("Use --seed")
                            || next_trim.is_empty()
                        {
                            break;
                        }
                        if let Some(act) = next_trim
                            .strip_prefix("=>")
                            .or_else(|| next_trim.strip_prefix("action:"))
                        {
                            action = Some(act.trim().to_string());
                        } else {
                            state_parts.push(next_trim.to_string());
                        }
                        i += 1;
                    }
                    steps.push(CounterexampleStep {
                        step: step_idx,
                        action,
                        state: state_parts.join(" "),
                    });
                    continue;
                }
            }
        } else if let Some(rest) = line.strip_prefix("State ") {
            if let Some((num_str, tail)) = rest.split_once(':') {
                if let Ok(step_idx) = num_str.trim().parse::<usize>() {
                    let tail_trim = tail.trim();
                    let action = if tail_trim.starts_with('<') {
                        tail_trim
                            .strip_prefix('<')
                            .and_then(|s| s.split('>').next())
                            .map(|s| s.trim().to_string())
                    } else if !tail_trim.is_empty() {
                        Some(tail_trim.to_string())
                    } else {
                        None
                    };
                    let mut state_parts = Vec::new();
                    i += 1;
                    while i < lines.len() {
                        let next_trim = lines[i].trim();
                        if next_trim.starts_with("State ")
                            || next_trim.starts_with("Error:")
                            || next_trim.is_empty()
                        {
                            break;
                        }
                        state_parts.push(next_trim.trim_start_matches("/\\").trim().to_string());
                        i += 1;
                    }
                    steps.push(CounterexampleStep {
                        step: step_idx,
                        action,
                        state: state_parts.join(", "),
                    });
                    continue;
                }
            }
        }
        i += 1;
    }

    let minimal_input = if steps.is_empty() {
        None
    } else {
        let summary: Vec<String> = steps
            .iter()
            .map(|s| match &s.action {
                Some(act) => format!("S{}:{} -> {}", s.step, act, s.state),
                None => format!("S{}: {}", s.step, s.state),
            })
            .collect();
        Some(summary.join(" ; "))
    };

    CounterexampleTrace {
        runner_kind: kind.as_str().to_string(),
        probe_id: None,
        property_name,
        seed,
        minimal_input,
        shrunk: !steps.is_empty(),
        steps,
        invariant_violated,
        spec_file: None,
        target_nodes: Vec::new(),
        replay_code: None,
        raw_excerpt: truncate_excerpt(combined),
    }
}

fn parse_hypothesis(combined: &str) -> CounterexampleTrace {
    let mut property_name: Option<String> = None;
    let mut minimal_input: Option<String> = None;
    let mut invariant_violated: Option<String> = None;
    let mut steps: Vec<CounterexampleStep> = Vec::new();
    let seed = extract_after_marker(combined, "--hypothesis-seed=")
        .or_else(|| extract_after_marker(combined, "@seed("));

    let lines: Vec<&str> = combined.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("Falsifying example:") {
            let mut collected = Vec::new();
            let first = rest.trim();
            if !first.is_empty() {
                collected.push(first.to_string());
            }
            i += 1;
            while i < lines.len() {
                let raw_line = lines[i];
                let next_trim = raw_line.trim();
                if next_trim.is_empty()
                    || next_trim.starts_with("You can reproduce")
                    || next_trim.starts_with("Traceback")
                    || next_trim.starts_with("Explanation:")
                    || next_trim.starts_with("===")
                    || next_trim.starts_with("---")
                {
                    break;
                }
                if raw_line.starts_with(' ')
                    || raw_line.starts_with('\t')
                    || next_trim.starts_with("state.")
                    || next_trim.starts_with("state =")
                    || next_trim.ends_with(')')
                    || next_trim.ends_with(',')
                {
                    collected.push(next_trim.to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            let joined = collected.join(" ");
            if collected.iter().any(|l| l.starts_with("state.") || l.starts_with("state =")) {
                for (step_idx, step_line) in collected.iter().enumerate() {
                    steps.push(CounterexampleStep {
                        step: step_idx,
                        action: Some(step_line.clone()),
                        state: step_line.clone(),
                    });
                }
            }
            if let Some(call_name) = joined.split('(').next() {
                let name = call_name.trim();
                if !name.is_empty() && !name.contains(' ') {
                    property_name = Some(name.to_string());
                }
            }
            if !joined.is_empty() {
                minimal_input = Some(joined);
            }
            continue;
        }
        if trimmed.starts_with("AssertionError") || trimmed.starts_with("E       AssertionError") {
            invariant_violated = Some(trimmed.trim_start_matches("E       ").to_string());
        } else if property_name.is_none() && trimmed.starts_with("FAILED ") {
            if let Some(after) = trimmed.strip_prefix("FAILED ") {
                if let Some((_, fn_name)) = after.split_once("::") {
                    if let Some(name) = fn_name.split_whitespace().next() {
                        property_name = Some(name.to_string());
                    }
                }
            }
        }
        i += 1;
    }

    let shrunk = minimal_input.is_some() && !combined.contains("shrinking disabled");
    CounterexampleTrace {
        runner_kind: ProbeRunnerKind::Hypothesis.as_str().to_string(),
        probe_id: None,
        property_name,
        seed,
        minimal_input,
        steps,
        shrunk,
        invariant_violated,
        spec_file: None,
        target_nodes: Vec::new(),
        replay_code: None,
        raw_excerpt: truncate_excerpt(combined),
    }
}

fn parse_proptest(combined: &str) -> CounterexampleTrace {
    let mut property_name: Option<String> = None;
    let mut minimal_input: Option<String> = None;
    let mut invariant_violated: Option<String> = None;
    let mut seed = extract_after_marker(combined, "seed = ")
        .or_else(|| extract_after_marker(combined, "seed="));

    let lines: Vec<&str> = combined.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("Test failed:") {
            invariant_violated = Some(rest.trim().to_string());
        } else if invariant_violated.is_none() && trimmed.contains("assertion") && trimmed.contains("failed") {
            invariant_violated = Some(trimmed.to_string());
        }
        if let Some(idx) = trimmed.find("minimal failing input:") {
            let mut parts = Vec::new();
            let tail = trimmed[idx + "minimal failing input:".len()..].trim();
            if !tail.is_empty() {
                parts.push(tail.to_string());
            }
            i += 1;
            while i < lines.len() {
                let raw = lines[i];
                let t = raw.trim();
                if t.is_empty()
                    || t.starts_with("successes:")
                    || t.starts_with("local rejects:")
                    || t.starts_with("global rejects:")
                    || t.starts_with("note:")
                    || t.starts_with("test ")
                {
                    break;
                }
                if raw.starts_with(' ') || raw.starts_with('\t') {
                    parts.push(t.to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            minimal_input = Some(parts.join(", "));
            continue;
        }
        if property_name.is_none() {
            if let Some(rest) = trimmed.strip_prefix("test ") {
                if let Some(name) = rest.strip_suffix("... FAILED") {
                    property_name = Some(name.trim().to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("thread '") {
                if let Some((name, _)) = rest.split_once("' panicked") {
                    property_name = Some(name.trim().to_string());
                }
            }
        }
        if seed.is_none() && trimmed.starts_with("cc ") {
            seed = Some(trimmed.trim_start_matches("cc ").trim().to_string());
        }
        i += 1;
    }

    let shrunk = minimal_input.is_some();
    CounterexampleTrace {
        runner_kind: ProbeRunnerKind::Proptest.as_str().to_string(),
        probe_id: None,
        property_name,
        seed,
        minimal_input,
        steps: Vec::new(),
        shrunk,
        invariant_violated,
        spec_file: None,
        target_nodes: Vec::new(),
        replay_code: None,
        raw_excerpt: truncate_excerpt(combined),
    }
}

fn parse_fast_check(combined: &str) -> CounterexampleTrace {
    let mut property_name: Option<String> = None;
    let mut minimal_input: Option<String> = None;
    let mut invariant_violated: Option<String> = None;
    let mut steps: Vec<CounterexampleStep> = Vec::new();
    let mut shrunk = false;
    let seed = extract_after_marker(combined, "seed: ")
        .or_else(|| extract_after_marker(combined, "seed:"));

    for line in combined.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Counterexample:") {
            let val = rest.trim().to_string();
            if !val.is_empty() {
                minimal_input = Some(val);
            }
        } else if let Some(rest) = trimmed.strip_prefix("Shrunk ") {
            if let Some(count_str) = rest.split_whitespace().next() {
                if let Ok(count) = count_str.parse::<u64>() {
                    shrunk = count > 0;
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Got error:") {
            invariant_violated = Some(rest.trim().to_string());
        } else if invariant_violated.is_none()
            && (trimmed.starts_with("AssertionError") || trimmed.starts_with("Error:"))
        {
            invariant_violated = Some(trimmed.to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Commands:") {
            let cmds = rest.trim().trim_matches(['[', ']']);
            for (idx, part) in cmds.split(',').enumerate() {
                let act = part.trim();
                if !act.is_empty() {
                    steps.push(CounterexampleStep {
                        step: idx,
                        action: Some(act.to_string()),
                        state: act.to_string(),
                    });
                }
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("× ")
            .or_else(|| trimmed.strip_prefix("✕ "))
        {
            let name = rest.trim();
            if !name.is_empty() {
                property_name = Some(name.to_string());
            }
        } else if property_name.is_none() {
            if let Some(rest) = trimmed.strip_prefix("FAIL ") {
                let name = rest.trim();
                if !name.is_empty() {
                    property_name = Some(name.to_string());
                }
            }
        }
    }

    CounterexampleTrace {
        runner_kind: ProbeRunnerKind::FastCheck.as_str().to_string(),
        probe_id: None,
        property_name,
        seed,
        minimal_input,
        steps,
        shrunk,
        invariant_violated,
        spec_file: None,
        target_nodes: Vec::new(),
        replay_code: None,
        raw_excerpt: truncate_excerpt(combined),
    }
}

fn parse_kani(combined: &str) -> CounterexampleTrace {
    let mut property_name: Option<String> = None;
    let mut minimal_input: Option<String> = None;
    let mut invariant_violated: Option<String> = None;
    let mut steps: Vec<CounterexampleStep> = Vec::new();
    let mut playback_lines = Vec::new();
    let mut in_playback = false;

    for line in combined.lines() {
        let trimmed = line.trim();
        let bullet_stripped = trimmed.trim_start_matches('-').trim();
        if let Some(rest) = bullet_stripped.strip_prefix("Checking harness ") {
            property_name = Some(rest.trim_end_matches("...").trim().to_string());
        } else if let Some(rest) = bullet_stripped.strip_prefix("Description:") {
            invariant_violated = Some(rest.trim().trim_matches('"').to_string());
        } else if invariant_violated.is_none() && bullet_stripped.contains("Status: FAILURE") {
            invariant_violated = Some(bullet_stripped.to_string());
        } else if trimmed.contains("concrete_playback_run(") {
            in_playback = true;
            playback_lines.push(trimmed.to_string());
        } else if in_playback {
            if trimmed.is_empty() || trimmed.starts_with('}') || trimmed.starts_with("VERIFICATION:")
            {
                in_playback = false;
            } else {
                playback_lines.push(trimmed.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("State ") {
            if let Some((num_str, tail)) = rest.split_once(':') {
                if let Ok(step_idx) = num_str.trim().parse::<usize>() {
                    steps.push(CounterexampleStep {
                        step: step_idx,
                        action: None,
                        state: tail.trim().to_string(),
                    });
                }
            }
        }
    }
    if !playback_lines.is_empty() {
        minimal_input = Some(playback_lines.join(" "));
    }

    CounterexampleTrace {
        runner_kind: ProbeRunnerKind::Kani.as_str().to_string(),
        probe_id: None,
        property_name,
        seed: None,
        minimal_input,
        steps,
        shrunk: false,
        invariant_violated,
        spec_file: None,
        target_nodes: Vec::new(),
        replay_code: None,
        raw_excerpt: truncate_excerpt(combined),
    }
}

/// Parse a minimal or shrunk [`CounterexampleTrace`] from runner stdout/stderr according to `kind`.
pub fn parse_counterexample(
    kind: ProbeRunnerKind,
    stdout: &str,
    stderr: &str,
) -> CounterexampleTrace {
    if let Some(json_trace) = parse_json_counterexample(kind, stdout, stderr) {
        return json_trace;
    }
    let combined = combine_output(stdout, stderr);
    match kind {
        ProbeRunnerKind::Quint | ProbeRunnerKind::Tla => parse_quint_or_tla(kind, &combined),
        ProbeRunnerKind::Hypothesis => parse_hypothesis(&combined),
        ProbeRunnerKind::Proptest => parse_proptest(&combined),
        ProbeRunnerKind::FastCheck => parse_fast_check(&combined),
        ProbeRunnerKind::BloodModel | ProbeRunnerKind::BloodProperty => {
            crate::blood::trace(&parse_json_value(stdout).unwrap_or_default())
        }
        ProbeRunnerKind::Kani => parse_kani(&combined),
        ProbeRunnerKind::Json => CounterexampleTrace {
            runner_kind: ProbeRunnerKind::Json.as_str().to_string(),
            probe_id: None,
            property_name: None,
            seed: None,
            minimal_input: None,
            steps: Vec::new(),
            shrunk: false,
            invariant_violated: combined.lines().next().map(str::trim).map(String::from),
            spec_file: None,
            target_nodes: Vec::new(),
            replay_code: None,
            raw_excerpt: truncate_excerpt(&combined),
        },
        ProbeRunnerKind::Command => {
            if combined.contains("Falsifying example:") {
                parse_hypothesis(&combined)
            } else if combined.contains("minimal failing input:") {
                parse_proptest(&combined)
            } else if combined.contains("Counterexample:") && combined.contains("Shrunk ") {
                parse_fast_check(&combined)
            } else if combined.contains("[State 0]") || combined.contains("State 1:") {
                parse_quint_or_tla(ProbeRunnerKind::Command, &combined)
            } else if combined.contains("concrete_playback_run(") || combined.contains("Status: FAILURE")
            {
                parse_kani(&combined)
            } else {
                CounterexampleTrace {
                    runner_kind: ProbeRunnerKind::Command.as_str().to_string(),
                    probe_id: None,
                    property_name: None,
                    seed: extract_after_marker(&combined, "seed="),
                    minimal_input: None,
                    steps: Vec::new(),
                    shrunk: false,
                    invariant_violated: combined.lines().next().map(str::trim).map(String::from),
                    spec_file: None,
                    target_nodes: Vec::new(),
                    replay_code: None,
                    raw_excerpt: truncate_excerpt(&combined),
                }
            }
        }
    }
}

fn enrich_trace(
    mut trace: CounterexampleTrace,
    probe: &BehavioralProbeConfig,
    graph: &SemanticGraph,
) -> CounterexampleTrace {
    trace.probe_id.get_or_insert_with(|| probe.id.clone());
    if trace.seed.is_none() {
        trace.seed = probe.seed.map(|s| s.to_string());
    }
    if trace.spec_file.is_none() {
        trace.spec_file = probe.spec_files.first().cloned();
    }
    if trace.target_nodes.is_empty() {
        trace.target_nodes = resolve_probe_target_nodes(graph, probe);
    }
    trace
}

fn probe_cache_key_if_eligible(
    cache: Option<&VerificationCache>,
    probe: &BehavioralProbeConfig,
    argv: &[String],
    graph: &SemanticGraph,
    policy: &SandboxPolicy,
    is_loop2_background: bool,
) -> Result<(VerificationCacheKey, DeterminismTier), (CheckDeterminismClass, EvidenceReason)> {
    let Some(cache) = cache else {
        let (class, reason) = if is_loop2_background || !probe.allow_cache || probe.seed.is_none() {
            (
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::NonDeterministicCheck,
            )
        } else {
            sandbox_policy_bypass_reason(policy).unwrap_or((
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceReason::CacheDisabled,
            ))
        };
        return Err((class, reason));
    };
    if is_loop2_background || !probe.allow_cache {
        cache.record_bypass();
        return Err((
            CheckDeterminismClass::NonDeterministic,
            EvidenceReason::NonDeterministicCheck,
        ));
    }
    if cache.non_determinism_policy() == NonDeterminismPolicy::DisallowAll {
        cache.record_bypass();
        return Err((
            CheckDeterminismClass::NonDeterministic,
            EvidenceReason::PolicyDisallowsNonDeterministicReuse,
        ));
    }
    if let Some((class, reason)) = sandbox_policy_bypass_reason(policy) {
        cache.record_bypass();
        return Err((class, reason));
    }
    let Some(seed) = probe.seed else {
        cache.record_bypass();
        return Err((
            CheckDeterminismClass::NonDeterministic,
            EvidenceReason::NonDeterministicCheck,
        ));
    };
    if let Some((class, reason)) = graph_nondeterminism_reason(graph) {
        cache.record_bypass();
        return Err((class, reason));
    }
    let tier = DeterminismTier::SeededBounded { seed };
    let salt = Some(cache.effective_salt_for_policy(policy));
    let mut spec_hasher = Sha256::new();
    spec_hasher.update(b"ket-behavioral-probe-v2:");
    if probe.kind.blood() {
        let digest = crate::cache::compiler_digest("blood").ok_or_else(|| {
            cache.record_bypass();
            (
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceReason::UnknownInput,
            )
        })?;
        spec_hasher.update(digest.as_bytes());
    }
    spec_hasher.update(probe.id.as_bytes());
    spec_hasher.update([0]);
    spec_hasher.update(probe.kind.as_str().as_bytes());
    spec_hasher.update([0]);
    for arg in argv {
        spec_hasher.update(arg.as_bytes());
        spec_hasher.update([0]);
    }
    if let Some(m) = probe.max_examples {
        spec_hasher.update(format!("ex:{m}").as_bytes());
    }
    if let Some(s) = probe.max_steps {
        spec_hasher.update(format!("st:{s}").as_bytes());
    }
    for f in &probe.spec_files {
        spec_hasher.update(f.as_bytes());
        spec_hasher.update([0]);
    }
    let verifier_fingerprint = verifier_fingerprint_for_probe_checked(
        probe.kind.as_str(),
        argv,
        graph,
        tier,
        salt.as_deref(),
        policy,
    )
    .map_err(|reason| {
        cache.record_bypass();
        (CheckDeterminismClass::EnvironmentDependent, reason)
    })?;
    let config_and_asset_digest =
        config_and_asset_digest_checked(graph, PROBE_CONFIG_MARKERS, None).map_err(|reason| {
            cache.record_bypass();
            (CheckDeterminismClass::EnvironmentDependent, reason)
        })?;
    let key = VerificationCacheKey {
        verifier_fingerprint,
        witness_or_suite_hash: hex::encode(spec_hasher.finalize()),
        transitive_subgraph_digest: graph.merkle_root_hex(),
        config_and_asset_digest,
    };
    Ok((key, tier))
}

fn execute_probe_process(
    root: &Path,
    command: &[String],
    policy: &SandboxPolicy,
) -> Result<WitnessExecOutput, String> {
    if policy.is_cancelled() {
        return Err("Verification cancelled".to_string());
    }
    let (program, rest_args) = command.split_first().ok_or("Missing probe command")?;
    let arg_refs: Vec<&str> = rest_args.iter().map(String::as_str).collect();
    let out = run_sandboxed_witness_with_policy(program, &arg_refs, root, policy)
        .map_err(|e| format!("Missing or unexecutable runner '{program}': Cannot run {program}: {e}"))?;
    if out.cancelled {
        return Err(format!("{program}: Verification cancelled"));
    }
    if out.timed_out || out.exit_code.is_none() {
        return Err(format!("{program}: {}", out.status_desc));
    }
    Ok(out)
}

/// Execute a single configured behavioral probe for pre-publication landing verification.
///
/// Unlike [`execute_behavioral_probe`], infrastructure errors (timeout, cancellation, missing
/// runner, or sandbox denial) are converted into explicit failing [`WitnessResult`] entries so
/// parallel pre-publication verification blocks publication deterministically with full telemetry.
pub fn execute_behavioral_probe_for_landing(
    workspace_root: &Path,
    graph: &SemanticGraph,
    probe: &BehavioralProbeConfig,
    base_policy: &SandboxPolicy,
    fallback_timeout: Duration,
    cache: Option<&VerificationCache>,
) -> (WitnessResult, bool) {
    let probe_policy = probe.sandbox_policy(base_policy, fallback_timeout);
    if probe_policy.is_cancelled() {
        return (
            WitnessResult {
                witness_id: format!("probe:{}", probe.id),
                description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                passed: false,
                error: Some(format!(
                    "Behavioral probe '{}' cancelled before execution",
                    probe.id
                )),
                sandbox: None,
                counterexample: None,
            },
            false,
        );
    }
    let argv = match probe.resolved_command() {
        Ok(argv) => argv,
        Err(err) => {
            return (
                WitnessResult {
                    witness_id: format!("probe:{}", probe.id),
                    description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                    passed: false,
                    error: Some(format!("Behavioral probe '{}' misconfigured: {err}", probe.id)),
                    sandbox: None,
                    counterexample: None,
                },
                false,
            );
        }
    };
    let cache_slot =
        probe_cache_key_if_eligible(cache, probe, &argv, graph, &probe_policy, false);
    if let (Some(c), Ok((key, tier))) = (cache, cache_slot.as_ref()) {
        if let Some(CachedVerificationPayload::SuiteWitness { result }) = c.get(key, *tier) {
            return (result, true);
        }
    }

    let output = if probe.kind.blood() {
        match crate::blood::run_probe(graph, &argv, &probe_policy) {
            Ok(out) => out,
            Err(err) => {
                return (
                    WitnessResult {
                        witness_id: format!("probe:{}", probe.id),
                        description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                        passed: false,
                        error: Some(format!(
                            "Behavioral probe '{}' blocked publication: {err}",
                            probe.id
                        )),
                        sandbox: None,
                        counterexample: None,
                    },
                    false,
                );
            }
        }
    } else {
        let Some((program, rest_args)) = argv.split_first() else {
            return (
                WitnessResult {
                    witness_id: format!("probe:{}", probe.id),
                    description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                    passed: false,
                    error: Some(format!("Behavioral probe '{}' has empty command", probe.id)),
                    sandbox: None,
                    counterexample: None,
                },
                false,
            );
        };
        let arg_refs: Vec<&str> = rest_args.iter().map(String::as_str).collect();
        match run_sandboxed_witness_with_policy(program, &arg_refs, workspace_root, &probe_policy) {
            Ok(out) => out,
            Err(err) => {
                return (
                    WitnessResult {
                        witness_id: format!("probe:{}", probe.id),
                        description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                        passed: false,
                        error: Some(format!(
                            "Behavioral probe '{}' runner unavailable (Cannot run {program}: {err})",
                            probe.id
                        )),
                        sandbox: None,
                        counterexample: None,
                    },
                    false,
                );
            }
        }
    };

    if output.cancelled {
        return (
            WitnessResult {
                witness_id: format!("probe:{}", probe.id),
                description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                passed: false,
                error: Some(format!("Behavioral probe '{}' cancelled", probe.id)),
                sandbox: Some(output.telemetry),
                counterexample: None,
            },
            false,
        );
    }
    if output.timed_out {
        return (
            WitnessResult {
                witness_id: format!("probe:{}", probe.id),
                description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                passed: false,
                error: Some(format!(
                    "Behavioral probe '{}' timed out: {}",
                    probe.id, output.status_desc
                )),
                sandbox: Some(output.telemetry),
                counterexample: None,
            },
            false,
        );
    }
    if output.exit_code.is_none() {
        return (
            WitnessResult {
                witness_id: format!("probe:{}", probe.id),
                description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                passed: false,
                error: Some(format!(
                    "Behavioral probe '{}' did not complete cleanly: {}",
                    probe.id, output.status_desc
                )),
                sandbox: Some(output.telemetry),
                counterexample: None,
            },
            false,
        );
    }

    let (passed, failure) = if probe.kind.blood() {
        match crate::blood::verdict(&output, &probe.id, &probe.spec_files[0]) {
            Ok(v) => v,
            Err(err) => {
                return (
                    WitnessResult {
                        witness_id: format!("probe:{}", probe.id),
                        description: format!("{} probe {}", probe.kind.as_str(), probe.id),
                        passed: false,
                        error: Some(format!(
                            "Behavioral probe '{}' blocked publication: {err}",
                            probe.id
                        )),
                        sandbox: Some(output.telemetry),
                        counterexample: None,
                    },
                    false,
                );
            }
        }
    } else {
        let json_passed =
            parse_json_value(&output.stdout).and_then(|v| v.get("passed").and_then(Value::as_bool));
        (output.success && json_passed != Some(false), None)
    };
    let (error, counterexample) = if passed {
        (None, None)
    } else {
        let mut trace = failure
            .unwrap_or_else(|| parse_counterexample(probe.kind, &output.stdout, &output.stderr));
        if probe.kind.blood() {
            trace.runner_kind = probe.kind.as_str().into();
        }
        let trace = enrich_trace(trace, probe, graph);
        let summary = format_counterexample_summary(&probe.id, &trace, &output.status_desc);
        (Some(summary), Some(trace))
    };

    let result = WitnessResult {
        witness_id: format!("probe:{}", probe.id),
        description: format!("{} probe {}", probe.kind.as_str(), probe.id),
        passed,
        error,
        sandbox: Some(output.telemetry),
        counterexample,
    };

    if let (Some(c), Ok((key, tier))) = (cache, cache_slot.as_ref()) {
        c.put(
            key,
            *tier,
            CachedVerificationPayload::SuiteWitness {
                result: result.clone(),
            },
        );
    }

    (result, false)
}

/// Execute a single configured behavioral probe inside the projected workspace under `policy`.
///
/// Loop-2 background executions (`is_loop2_background == true`) never read or write the
/// verification cache. Synchronous integration-gate runs only cache when `probe.allow_cache` is
/// `true`, `probe.seed` is explicitly set, non-determinism policy allows seeded reuse, and
/// execution is sandboxed without non-deterministic or mutable external effects.
pub fn execute_behavioral_probe(
    workspace_root: &Path,
    graph: &SemanticGraph,
    probe: &BehavioralProbeConfig,
    base_policy: &SandboxPolicy,
    fallback_timeout: Duration,
    cache: Option<&VerificationCache>,
    is_loop2_background: bool,
) -> Result<(WitnessResult, bool), String> {
    let (result, decision) = execute_behavioral_probe_detailed(
        workspace_root,
        graph,
        probe,
        base_policy,
        fallback_timeout,
        cache,
        is_loop2_background,
    )?;
    Ok((result, decision.outcome == EvidenceOutcome::Reused))
}

/// Execute a single configured behavioral probe and return both its [`WitnessResult`] and
/// structured [`EvidenceDecision`] for diagnostics and check-count accounting.
pub fn execute_behavioral_probe_detailed(
    workspace_root: &Path,
    graph: &SemanticGraph,
    probe: &BehavioralProbeConfig,
    base_policy: &SandboxPolicy,
    fallback_timeout: Duration,
    cache: Option<&VerificationCache>,
    is_loop2_background: bool,
) -> Result<(WitnessResult, EvidenceDecision), String> {
    let check_id = format!("probe:{}", probe.id);
    let argv = probe.resolved_command()?;
    let probe_policy = probe.sandbox_policy(base_policy, fallback_timeout);
    let cache_slot =
        probe_cache_key_if_eligible(cache, probe, &argv, graph, &probe_policy, is_loop2_background);
    let (slot_opt, miss_class, miss_outcome, miss_reason) = match (cache, cache_slot) {
        (Some(c), Ok((key, tier))) => match c.get_detailed(&key, tier) {
            CacheLookupResult::Hit(payload) => {
                if let CachedVerificationPayload::SuiteWitness { result } = *payload {
                    let reason = if result.passed {
                        EvidenceReason::CacheHitFull
                    } else {
                        EvidenceReason::CacheHitNegative
                    };
                    return Ok((
                        result,
                        EvidenceDecision {
                            check_id,
                            class: CheckDeterminismClass::EnvironmentDependent,
                            outcome: EvidenceOutcome::Reused,
                            reason,
                            actual_executed: false,
                            detail: None,
                        },
                    ));
                }
                (
                    Some((key, tier)),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
            CacheLookupResult::Corrupt => (
                Some((key, tier)),
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Recomputed,
                EvidenceReason::TamperedOrCorrupt,
            ),
            CacheLookupResult::Expired => (
                Some((key, tier)),
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Recomputed,
                EvidenceReason::ExpiredTtl,
            ),
            CacheLookupResult::Bypassed(r) => (
                None,
                CheckDeterminismClass::NonDeterministic,
                EvidenceOutcome::Bypassed,
                r,
            ),
            CacheLookupResult::Miss => (
                Some((key, tier)),
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Recomputed,
                EvidenceReason::CacheMiss,
            ),
        },
        (_, Err((class, reason))) => (None, class, EvidenceOutcome::Bypassed, reason),
        (None, Ok(_)) => (
            None,
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceOutcome::Bypassed,
            EvidenceReason::CacheDisabled,
        ),
    };

    let output = if probe.kind.blood() {
        crate::blood::run_probe(graph, &argv, &probe_policy)?
    } else {
        execute_probe_process(workspace_root, &argv, &probe_policy)?
    };
    let (passed, failure) = if probe.kind.blood() {
        crate::blood::verdict(&output, &probe.id, &probe.spec_files[0])?
    } else {
        let json_passed =
            parse_json_value(&output.stdout).and_then(|v| v.get("passed").and_then(Value::as_bool));
        (output.success && json_passed != Some(false), None)
    };
    let (error, counterexample) = if passed {
        (None, None)
    } else {
        let mut trace = failure
            .unwrap_or_else(|| parse_counterexample(probe.kind, &output.stdout, &output.stderr));
        if probe.kind.blood() {
            trace.runner_kind = probe.kind.as_str().into();
        }
        let trace = enrich_trace(trace, probe, graph);
        let summary = format_counterexample_summary(&probe.id, &trace, &output.status_desc);
        (Some(summary), Some(trace))
    };

    let result = WitnessResult {
        witness_id: check_id.clone(),
        description: format!("{} probe {}", probe.kind.as_str(), probe.id),
        passed,
        error,
        sandbox: Some(output.telemetry),
        counterexample,
    };

    if let (Some(c), Some((key, tier))) = (cache, slot_opt.as_ref()) {
        c.put(
            key,
            *tier,
            CachedVerificationPayload::SuiteWitness {
                result: result.clone(),
            },
        );
    }

    Ok((
        result,
        EvidenceDecision {
            check_id,
            class: miss_class,
            outcome: miss_outcome,
            reason: miss_reason,
            actual_executed: true,
            detail: None,
        },
    ))
}

/// Format a concise human- and agent-readable summary of a failed behavioral probe and its trace.
pub fn format_counterexample_summary(
    probe_id: &str,
    trace: &CounterexampleTrace,
    status_desc: &str,
) -> String {
    let mut parts = vec![format!(
        "Behavioral probe '{probe_id}' ({}) failed ({status_desc})",
        trace.runner_kind
    )];
    if let Some(ref inv) = trace.invariant_violated {
        parts.push(format!("invariant: {inv}"));
    }
    if let Some(ref input) = trace.minimal_input {
        parts.push(format!("counterexample: {input}"));
    } else if !trace.steps.is_empty() {
        parts.push(format!("trace steps: {}", trace.steps.len()));
    }
    if let Some(ref seed) = trace.seed {
        parts.push(format!("seed: {seed}"));
    }
    parts.join(" | ")
}

fn sanitize_witness_id_fragment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "regression".to_string()
    } else {
        cleaned
    }
}

fn escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn looks_like_expression(expr: &str) -> bool {
    let t = expr.trim();
    if t.is_empty() || t.contains('\n') || t.contains(';') {
        return false;
    }
    if is_trivial_tautology_expr(t) {
        return false;
    }
    let has_op = ["==", "!=", "<=", ">=", "<", ">", "(", ")"]
        .iter()
        .any(|tok| t.contains(tok));
    let starts_prose = t.starts_with("Invariant ")
        || t.starts_with("Status:")
        || t.starts_with("[violation]")
        || t.starts_with("AssertionError:")
        || t.starts_with("Error:");
    has_op && !starts_prose
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if let Some(inner) = trimmed.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            let mut depth = 0usize;
            let mut wraps_whole = true;
            for (idx, ch) in inner.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        if depth == 0 {
                            wraps_whole = false;
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
                let _ = idx;
            }
            if wraps_whole && depth == 0 {
                s = inner;
                continue;
            }
        }
        return trimmed;
    }
}

fn is_constant_literal_token(s: &str) -> bool {
    let t = strip_outer_parens(s);
    if t.is_empty() {
        return false;
    }
    if matches!(t, "true" | "false" | "True" | "False" | "None" | "null" | "undefined") {
        return true;
    }
    if t.parse::<i64>().is_ok() || t.parse::<f64>().is_ok() {
        return true;
    }
    (t.len() >= 2 && t.starts_with('"') && t.ends_with('"'))
        || (t.len() >= 2 && t.starts_with('\'') && t.ends_with('\''))
}

fn is_trivial_tautology_expr(expr: &str) -> bool {
    let t = strip_outer_parens(expr);
    if matches!(
        t,
        "true" | "True" | "!false" | "not False" | "not (False)" | "! (false)"
    ) {
        return true;
    }
    for op in ["===", "==", "!==", "!="] {
        if let Some((lhs, rhs)) = t.split_once(op) {
            let l = strip_outer_parens(lhs);
            let r = strip_outer_parens(rhs);
            if is_constant_literal_token(l) && is_constant_literal_token(r) {
                return true;
            }
            if (op == "==" || op == "===") && l == r && !l.contains('(') {
                return true;
            }
        }
    }
    false
}

fn strip_comments_for_language(code: &str, language: &str) -> String {
    match language {
        "ts" | "svelte" | "rs" => {
            let mut out = String::with_capacity(code.len());
            let bytes = code.as_bytes();
            let mut i = 0usize;
            let mut in_str = false;
            let mut quote = b'"';
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    out.push(b as char);
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == quote {
                        in_str = false;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' || (language != "rs" && b == b'`') {
                    in_str = true;
                    quote = b;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    i += 2;
                    while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                        if bytes[i] == b'\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                out.push(b as char);
                i += 1;
            }
            out
        }
        _ => {
            let mut lines = Vec::new();
            for line in code.lines() {
                let mut out = String::with_capacity(line.len());
                let mut in_str = false;
                let mut quote = '\0';
                let mut escaped = false;
                for ch in line.chars() {
                    if in_str {
                        out.push(ch);
                        if escaped {
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == quote {
                            in_str = false;
                        }
                    } else if ch == '"' || ch == '\'' {
                        in_str = true;
                        quote = ch;
                        out.push(ch);
                    } else if ch == '#' {
                        break;
                    } else {
                        out.push(ch);
                    }
                }
                lines.push(out);
            }
            lines.join("\n")
        }
    }
}

fn split_top_level_first_arg(args: &str) -> &str {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut quote = '\0';
    let mut escaped = false;
    for (idx, ch) in args.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = true;
                quote = ch;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return args[..idx].trim(),
            _ => {}
        }
    }
    args.trim()
}

fn split_top_level_two_args(args: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut quote = '\0';
    let mut escaped = false;
    let mut first_comma = None;
    let mut second_comma = None;
    for (idx, ch) in args.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = true;
                quote = ch;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if first_comma.is_none() {
                    first_comma = Some(idx);
                } else {
                    second_comma = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let c1 = first_comma?;
    let a = args[..c1].trim();
    let b = match second_comma {
        Some(c2) => args[c1 + 1..c2].trim(),
        None => args[c1 + 1..].trim(),
    };
    Some((a, b))
}

fn extract_balanced_paren_body(s: &str) -> Option<&str> {
    let open = s.find('(')?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut quote = '\0';
    let mut escaped = false;
    for (offset, ch) in s[open..].char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = true;
                quote = ch;
            }
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&s[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Validate that regression witness code contains a real, non-vacuous assertion.
///
/// Rejects tautologies (`assert True`, `assert!(true)`, `if (!true)`) and silently
/// discarded function return values.
pub fn validate_non_vacuous_witness_code(code: &str, language: &str) -> Result<(), String> {
    let stripped = strip_comments_for_language(code, language);
    let non_empty_lines: Vec<&str> = stripped
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty_lines.is_empty() {
        return Err("Vacuous regression witness rejected: witness code is empty".to_string());
    }
    let compact: String = non_empty_lines.join("\n");

    match language {
        "ts" | "svelte" => {
            if compact.contains("typeof result === \"boolean\"")
                || compact.contains("typeof result === 'boolean'")
            {
                return Err(
                    "Vacuous regression witness rejected: conditional boolean type check passes vacuously on non-boolean results"
                        .to_string(),
                );
            }
            for line in &non_empty_lines {
                if let Some(rest) = line.strip_prefix("if") {
                    let rest_t = rest.trim_start();
                    if rest_t.starts_with('(') {
                        if let Some(cond) = extract_balanced_paren_body(rest_t) {
                            let c = strip_outer_parens(cond);
                            if matches!(c, "false" | "!true" | "! true") {
                                return Err(format!(
                                    "Vacuous regression witness rejected: unreachable guard `if ({cond})`"
                                ));
                            }
                            if let Some(neg) = c.strip_prefix('!') {
                                if is_trivial_tautology_expr(neg) {
                                    return Err(format!(
                                        "Vacuous regression witness rejected: tautological guard `if ({cond})`"
                                    ));
                                }
                            }
                        }
                    }
                }
                for prefix in ["assert(", "assert.ok(", "console.assert("] {
                    if let Some(pos) = line.find(prefix) {
                        if let Some(body) = extract_balanced_paren_body(&line[pos..]) {
                            let first = split_top_level_first_arg(body);
                            if is_trivial_tautology_expr(first) {
                                return Err(format!(
                                    "Vacuous regression witness rejected: tautological assertion `{prefix}{first})`"
                                ));
                            }
                        }
                    }
                }
            }
            let has_check = compact.contains("throw ")
                || compact.contains("assert(")
                || compact.contains("assert.")
                || compact.contains("expect(")
                || compact.contains("process.exit(");
            if !has_check {
                return Err(
                    "Vacuous regression witness rejected: TypeScript witness must contain an explicit assertion or throw check"
                        .to_string(),
                );
            }
        }
        "rs" => {
            for line in &non_empty_lines {
                if let Some(rest) = line.strip_prefix("if ") {
                    let cond = rest.split('{').next().unwrap_or("").trim();
                    if strip_outer_parens(cond) == "false" {
                        return Err(
                            "Vacuous regression witness rejected: unreachable `if false` guard"
                                .to_string(),
                        );
                    }
                }
                for mac in ["assert!(", "debug_assert!("] {
                    if let Some(pos) = line.find(mac) {
                        if let Some(body) = extract_balanced_paren_body(&line[pos..]) {
                            let first = split_top_level_first_arg(body);
                            if is_trivial_tautology_expr(first) {
                                return Err(format!(
                                    "Vacuous regression witness rejected: tautological `{mac}{first})`"
                                ));
                            }
                        }
                    }
                }
                for mac in ["assert_eq!(", "debug_assert_eq!("] {
                    if let Some(pos) = line.find(mac) {
                        if let Some(body) = extract_balanced_paren_body(&line[pos..]) {
                            if let Some((lhs, rhs)) = split_top_level_two_args(body) {
                                let l = strip_outer_parens(lhs);
                                let r = strip_outer_parens(rhs);
                                if (is_constant_literal_token(l) && is_constant_literal_token(r))
                                    || (l == r && !l.contains('('))
                                {
                                    return Err(format!(
                                        "Vacuous regression witness rejected: trivial `{mac}{lhs}, {rhs})`"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            let has_check = compact.contains("assert!(")
                || compact.contains("assert_eq!(")
                || compact.contains("assert_ne!(")
                || compact.contains("debug_assert!(")
                || compact.contains("debug_assert_eq!(")
                || compact.contains("debug_assert_ne!(")
                || compact.contains("panic!(")
                || compact.contains("unreachable!(");
            if !has_check {
                return Err(
                    "Vacuous regression witness rejected: Rust witness must contain an explicit assertion or panic check (discarded calls like `let _ = ...` are forbidden)"
                        .to_string(),
                );
            }
        }
        _ => {
            if compact.contains("isinstance(result, bool)") {
                return Err(
                    "Vacuous regression witness rejected: conditional `isinstance(result, bool)` check passes vacuously on non-boolean results"
                        .to_string(),
                );
            }
            for line in &non_empty_lines {
                if let Some(rest) = line.strip_prefix("if ") {
                    let cond = rest.split(':').next().unwrap_or("").trim();
                    if matches!(strip_outer_parens(cond), "False" | "not True") {
                        return Err(format!(
                            "Vacuous regression witness rejected: unreachable Python guard `if {cond}:`"
                        ));
                    }
                }
                let assert_expr = line
                    .strip_prefix("assert ")
                    .or_else(|| line.strip_prefix("assert(").map(|r| r.trim_end_matches(')')));
                if let Some(rest) = assert_expr {
                    let cond = split_top_level_first_arg(rest);
                    if is_trivial_tautology_expr(cond) {
                        return Err(format!(
                            "Vacuous regression witness rejected: tautological Python assertion `assert {cond}`"
                        ));
                    }
                }
            }
            let has_check = compact.contains("assert ")
                || compact.contains("assert(")
                || compact.contains("raise ")
                || compact.contains("pytest.raises")
                || compact.contains("sys.exit(")
                || compact.contains(".assertEqual(")
                || compact.contains(".assertTrue(")
                || compact.contains(".assertFalse(");
            if !has_check {
                return Err(
                    "Vacuous regression witness rejected: Python witness must contain an explicit assert or raise check"
                        .to_string(),
                );
            }
        }
    }

    Ok(())
}

fn parse_named_assignments(input: &str) -> Option<Vec<(String, String)>> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with('{') {
        return None;
    }
    let inner = if let Some((_, rest)) = trimmed.split_once('(') {
        rest.strip_suffix(')').unwrap_or(rest)
    } else {
        trimmed
    };
    let mut pairs = Vec::new();
    for segment in inner.split(',') {
        let seg = segment.trim();
        let (k, v) = seg.split_once('=')?;
        let key = k.trim();
        let val = v.trim();
        if key.is_empty()
            || val.is_empty()
            || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return None;
        }
        pairs.push((key.to_string(), val.to_string()));
    }
    (!pairs.is_empty()).then_some(pairs)
}

fn parse_json_array_input(input: &str) -> Option<Vec<Value>> {
    let parsed: Value = serde_json::from_str(input.trim()).ok()?;
    parsed.as_array().cloned()
}

/// Convert a captured [`CounterexampleTrace`] into a fast deterministic Layer-1 regression [`Witness`].
///
/// Supports Python (`py`), TypeScript (`ts`), and Rust (`rs`). When `custom_code` or
/// `trace.replay_code` is provided it is validated for non-vacuity and used directly; otherwise
/// deterministic executable regression code is synthesized from `target_symbol`,
/// `trace.minimal_input`, and `trace.invariant_violated`.
///
/// Fails closed with an error if a meaningful non-vacuous assertion cannot be constructed
/// (never synthesizes `assert True`, `assert!(true)`, `if (!true)`, or discarded-return-value calls).
pub fn build_pinned_regression_witness(
    source_id: &str,
    trace: &CounterexampleTrace,
    language: &str,
    target_nodes: Vec<NodeId>,
    target_symbol: Option<&str>,
    explicit_witness_id: Option<&str>,
    custom_code: Option<&str>,
) -> Result<Witness, String> {
    let id = explicit_witness_id.map_or_else(
        || format!("pinned:{}", sanitize_witness_id_fragment(source_id)),
        String::from,
    );
    let label = trace
        .property_name
        .as_deref()
        .or(trace.probe_id.as_deref())
        .unwrap_or(source_id);
    let description = format!(
        "Pinned {} counterexample regression ({label})",
        trace.runner_kind
    );

    let code = if let Some(explicit) = custom_code.filter(|s| !s.trim().is_empty()) {
        let trimmed = explicit.trim().to_string();
        validate_non_vacuous_witness_code(&trimmed, language)?;
        trimmed
    } else if let Some(replay) = trace.replay_code.as_deref().filter(|s| !s.trim().is_empty()) {
        let trimmed = replay.trim().to_string();
        validate_non_vacuous_witness_code(&trimmed, language)?;
        trimmed
    } else {
        let synthesized = synthesize_regression_code(trace, language, target_symbol, label)?;
        validate_non_vacuous_witness_code(&synthesized, language)?;
        synthesized
    };

    Ok(Witness {
        id,
        description,
        code,
        target_nodes,
    })
}

fn synthesis_failed(label: &str, detail: &str) -> String {
    format!(
        "Cannot synthesize a non-vacuous regression witness for '{label}': {detail}. Supply explicit regression assertion `code` or `counterexample.replayCode`."
    )
}

fn expr_is_self_contained_call(expr: &str) -> bool {
    expr.contains('(') && expr.contains(')') && !expr.contains("result")
}

fn synthesize_regression_code(
    trace: &CounterexampleTrace,
    language: &str,
    target_symbol: Option<&str>,
    label: &str,
) -> Result<String, String> {
    let msg = escape_double_quoted(&format!(
        "Pinned counterexample regression ({label})"
    ));
    let inv = trace
        .invariant_violated
        .as_deref()
        .map(str::trim)
        .filter(|s| looks_like_expression(s));
    let min_input = trace.minimal_input.as_deref().map(str::trim);

    match language {
        "ts" | "svelte" => synthesize_ts_regression(target_symbol, min_input, inv, &msg, label),
        "rs" => synthesize_rust_regression(target_symbol, min_input, inv, &msg, label),
        _ => synthesize_python_regression(target_symbol, min_input, inv, &msg, label),
    }
}

fn synthesize_python_regression(
    target_symbol: Option<&str>,
    min_input: Option<&str>,
    inv_expr: Option<&str>,
    msg: &str,
    label: &str,
) -> Result<String, String> {
    if let Some(expr) = inv_expr {
        if target_symbol.is_some_and(|sym| expr.contains(&format!("{sym}("))) {
            return Ok(format!("assert ({expr}), \"{msg}\""));
        }
    }
    if let (Some(sym), Some(input), Some(expr)) = (target_symbol, min_input, inv_expr) {
        if let Some(assignments) = parse_named_assignments(input) {
            let mut lines = Vec::new();
            let mut kw_args = Vec::new();
            for (k, v) in assignments {
                lines.push(format!("{k} = {v}"));
                kw_args.push(format!("{k}={k}"));
            }
            lines.push(format!("result = {sym}({})", kw_args.join(", ")));
            lines.push(format!("assert ({expr}), \"{msg}\""));
            return Ok(lines.join("\n"));
        }
        if let Some(arr) = parse_json_array_input(input) {
            let args: Vec<String> = arr.iter().map(Value::to_string).collect();
            let call = format!("result = {sym}({})", args.join(", "));
            return Ok(format!("{call}\nassert ({expr}), \"{msg}\""));
        }
        if input.contains(&format!("{sym}(")) {
            return Ok(format!("result = {input}\nassert ({expr}), \"{msg}\""));
        }
    }
    if let Some(expr) = inv_expr {
        if expr_is_self_contained_call(expr) {
            return Ok(format!("assert ({expr}), \"{msg}\""));
        }
    }
    Err(synthesis_failed(
        label,
        "trace lacks an executable target call and non-vacuous invariant expression",
    ))
}

fn synthesize_ts_regression(
    target_symbol: Option<&str>,
    min_input: Option<&str>,
    inv_expr: Option<&str>,
    msg: &str,
    label: &str,
) -> Result<String, String> {
    if let Some(expr) = inv_expr {
        if target_symbol.is_some_and(|sym| expr.contains(&format!("{sym}("))) {
            return Ok(format!("if (!({expr})) {{ throw new Error(\"{msg}\"); }}"));
        }
    }
    if let (Some(sym), Some(input), Some(expr)) = (target_symbol, min_input, inv_expr) {
        if let Some(arr) = parse_json_array_input(input) {
            let args: Vec<String> = arr.iter().map(Value::to_string).collect();
            let call = format!("const result = {sym}({});", args.join(", "));
            return Ok(format!(
                "{call}\nif (!({expr})) {{ throw new Error(\"{msg}\"); }}"
            ));
        }
        if let Some(assignments) = parse_named_assignments(input) {
            let mut lines = Vec::new();
            let mut arg_names = Vec::new();
            for (k, v) in assignments {
                lines.push(format!("const {k} = {v};"));
                arg_names.push(k);
            }
            lines.push(format!("const result = {sym}({});", arg_names.join(", ")));
            lines.push(format!("if (!({expr})) {{ throw new Error(\"{msg}\"); }}"));
            return Ok(lines.join("\n"));
        }
    }
    if let Some(expr) = inv_expr {
        if expr_is_self_contained_call(expr) {
            return Ok(format!("if (!({expr})) {{ throw new Error(\"{msg}\"); }}"));
        }
    }
    Err(synthesis_failed(
        label,
        "trace lacks an executable target call and non-vacuous invariant expression",
    ))
}

fn synthesize_rust_regression(
    target_symbol: Option<&str>,
    min_input: Option<&str>,
    inv_expr: Option<&str>,
    msg: &str,
    label: &str,
) -> Result<String, String> {
    if let Some(expr) = inv_expr {
        if target_symbol.is_some_and(|sym| expr.contains(&format!("{sym}("))) {
            return Ok(format!("assert!({expr}, \"{msg}\");"));
        }
    }
    if let (Some(sym), Some(input), Some(expr)) = (target_symbol, min_input, inv_expr) {
        if let Some(assignments) = parse_named_assignments(input) {
            let mut lines = Vec::new();
            let mut arg_names = Vec::new();
            for (k, v) in assignments {
                lines.push(format!("let {k} = {v};"));
                arg_names.push(k);
            }
            lines.push(format!("let result = {sym}({});", arg_names.join(", ")));
            lines.push(format!("assert!({expr}, \"{msg}\");"));
            return Ok(lines.join("\n"));
        }
        if let Some(arr) = parse_json_array_input(input) {
            let args: Vec<String> = arr.iter().map(Value::to_string).collect();
            let call = format!("let result = {sym}({});", args.join(", "));
            return Ok(format!("{call}\nassert!({expr}, \"{msg}\");"));
        }
    }
    if let Some(expr) = inv_expr {
        if expr_is_self_contained_call(expr) {
            return Ok(format!("assert!({expr}, \"{msg}\");"));
        }
    }
    Err(synthesis_failed(
        label,
        "trace lacks an executable target call and non-vacuous invariant expression",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quint_violation_trace_with_states_and_seed() {
        let out = r#"
An example execution:

[State 0]
{ balance: 100, charged: 0, status: "open" }

[State 1]
=> charge(100)
{ balance: 0, charged: 100, status: "paid" }

[State 2]
=> retry_charge(100)
{ balance: -100, charged: 200, status: "paid" }

[violation] Found an issue (12ms).
Use --seed=0xdeadbeef --max-steps=20 to reproduce.
"#;
        let trace = parse_counterexample(ProbeRunnerKind::Quint, out, "");
        assert_eq!(trace.runner_kind, "quint");
        assert_eq!(trace.seed.as_deref(), Some("0xdeadbeef"));
        assert_eq!(trace.steps.len(), 3);
        assert_eq!(trace.steps[0].step, 0);
        assert_eq!(trace.steps[1].action.as_deref(), Some("charge(100)"));
        assert_eq!(trace.steps[2].action.as_deref(), Some("retry_charge(100)"));
        assert!(trace.shrunk);
        assert!(trace
            .invariant_violated
            .as_deref()
            .is_some_and(|s| s.contains("[violation]")));
    }

    #[test]
    fn parses_tla_tlc_shortest_counterexample_trace() {
        let out = r#"
Error: Invariant NoCancelledToShipped is violated.
Error: The behavior up to this point is:
State 1: <Initial predicate>
/\ status = "pending"
/\ retries = 0

State 2: <Cancel line 14, col 5 to line 16, col 20 of module Order>
/\ status = "cancelled"
/\ retries = 0

State 3: <Ship line 18, col 5 to line 20, col 20 of module Order>
/\ status = "shipped"
/\ retries = 0
"#;
        let trace = parse_counterexample(ProbeRunnerKind::Tla, out, "");
        assert_eq!(trace.runner_kind, "tla");
        assert_eq!(trace.property_name.as_deref(), Some("NoCancelledToShipped"));
        assert_eq!(trace.steps.len(), 3);
        assert_eq!(trace.steps[0].step, 1);
        assert_eq!(trace.steps[0].action.as_deref(), Some("Initial predicate"));
        assert!(trace.steps[2].state.contains("shipped"));
        assert!(trace.shrunk);
    }

    #[test]
    fn parses_hypothesis_falsifying_example_and_seed() {
        let out = r"
FAILED tests/prop_refund.py::test_refund_never_exceeds_captured - AssertionError: total refund 150 > 100
Falsifying example: test_refund_never_exceeds_captured(
    captured=100,
    refund=150,
)
You can reproduce this example by temporarily adding @reproduce_failure('6.0', b'AAA') as a decorator or running with --hypothesis-seed=987654321
";
        let trace = parse_counterexample(ProbeRunnerKind::Hypothesis, out, "");
        assert_eq!(trace.runner_kind, "hypothesis");
        assert_eq!(
            trace.property_name.as_deref(),
            Some("test_refund_never_exceeds_captured")
        );
        assert_eq!(trace.seed.as_deref(), Some("987654321"));
        assert!(trace
            .minimal_input
            .as_deref()
            .is_some_and(|s| s.contains("captured=100") && s.contains("refund=150")));
        assert!(trace.shrunk);
    }

    #[test]
    fn parses_proptest_minimal_failing_input_and_seed() {
        let out = r"
test ledger::prop_no_overdraft ... FAILED
thread 'ledger::prop_no_overdraft' panicked at src/ledger.rs:42:9:
Test failed: balance went negative: -1.
minimal failing input: initial = 0, debit = 1
	successes: 4
	local rejects: 0
	global rejects: 0
cc 4f9a8c12e0123456789abcdef0123456789abcdef0123456789abcdef0123456
";
        let trace = parse_counterexample(ProbeRunnerKind::Proptest, out, "");
        assert_eq!(trace.runner_kind, "proptest");
        assert_eq!(
            trace.property_name.as_deref(),
            Some("ledger::prop_no_overdraft")
        );
        assert_eq!(
            trace.minimal_input.as_deref(),
            Some("initial = 0, debit = 1")
        );
        assert!(trace
            .seed
            .as_deref()
            .is_some_and(|s| s.starts_with("4f9a8c12")));
        assert!(trace.shrunk);
        assert!(trace
            .invariant_violated
            .as_deref()
            .is_some_and(|s| s.contains("balance went negative")));
    }

    #[test]
    fn parses_fast_check_shrunk_counterexample_and_seed() {
        let out = r#"
FAIL src/order.prop.test.ts
  × order state machine invariant
    Property failed after 17 tests
    { seed: -194827361, path: "16:0:1:0", endOnFailure: true }
    Counterexample: [100,150]
    Shrunk 5 time(s)
    Got error: Error: refund exceeds captured amount
"#;
        let trace = parse_counterexample(ProbeRunnerKind::FastCheck, out, "");
        assert_eq!(trace.runner_kind, "fast-check");
        assert_eq!(
            trace.property_name.as_deref(),
            Some("order state machine invariant")
        );
        assert_eq!(trace.seed.as_deref(), Some("-194827361"));
        assert_eq!(trace.minimal_input.as_deref(), Some("[100,150]"));
        assert!(trace.shrunk);
        assert!(trace
            .invariant_violated
            .as_deref()
            .is_some_and(|s| s.contains("refund exceeds captured amount")));
    }

    #[test]
    fn parses_kani_concrete_playback_counterexample() {
        let out = r#"
Checking harness verify_refund_bounds...
Check 1: verify_refund_bounds.assertion.1
	 - Status: FAILURE
	 - Description: "assertion failed: refunded <= captured"
Concrete playback unit test:
    kani::concrete_playback_run(vec![vec![100, 0, 0, 0], vec![150, 0, 0, 0]], verify_refund_bounds);
VERIFICATION:- FAILED
"#;
        let trace = parse_counterexample(ProbeRunnerKind::Kani, out, "");
        assert_eq!(trace.runner_kind, "kani");
        assert_eq!(trace.property_name.as_deref(), Some("verify_refund_bounds"));
        assert_eq!(
            trace.invariant_violated.as_deref(),
            Some("assertion failed: refunded <= captured")
        );
        assert!(trace
            .minimal_input
            .as_deref()
            .is_some_and(|s| s.contains("concrete_playback_run")));
    }

    #[test]
    fn parses_structured_json_counterexample_report() {
        let out = r#"{"passed":false,"counterexample":{"runnerKind":"quint","propertyName":"no_double_charge","seed":"42","minimalInput":"amount=100, retries=2","shrunk":true,"invariantViolated":"charged <= authorized","replayCode":"assert charge_once(100) == 100","steps":[{"step":0,"action":"init","state":"charged=0"},{"step":1,"action":"charge(100)","state":"charged=100"},{"step":2,"action":"retry(100)","state":"charged=200"}]}}"#;
        let trace = parse_counterexample(ProbeRunnerKind::Json, out, "");
        assert_eq!(trace.runner_kind, "quint");
        assert_eq!(trace.property_name.as_deref(), Some("no_double_charge"));
        assert_eq!(trace.seed.as_deref(), Some("42"));
        assert_eq!(trace.minimal_input.as_deref(), Some("amount=100, retries=2"));
        assert_eq!(trace.steps.len(), 3);
        assert!(trace.shrunk);
        assert_eq!(
            trace.replay_code.as_deref(),
            Some("assert charge_once(100) == 100")
        );
    }

    #[test]
    fn builds_deterministic_layer1_witnesses_for_py_ts_and_rs() {
        let trace = CounterexampleTrace {
            runner_kind: "proptest".to_string(),
            probe_id: Some("refund-prop".to_string()),
            property_name: Some("refund_bound".to_string()),
            seed: Some("42".to_string()),
            minimal_input: Some("captured = 100, requested = 150".to_string()),
            steps: vec![],
            shrunk: true,
            invariant_violated: Some("result <= captured".to_string()),
            spec_file: None,
            target_nodes: vec!["fn_refund".to_string()],
            replay_code: None,
            raw_excerpt: None,
        };

        let py = build_pinned_regression_witness(
            "p_1",
            &trace,
            "py",
            vec!["fn_refund".into()],
            Some("compute_refund"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(py.id, "pinned:p_1");
        assert!(py.code.contains("compute_refund(captured=captured, requested=requested)"));
        assert!(py.code.contains("assert (result <= captured)"));

        let ts = build_pinned_regression_witness(
            "p_1",
            &trace,
            "ts",
            vec!["fn_refund".into()],
            Some("computeRefund"),
            None,
            None,
        )
        .unwrap();
        assert!(ts.code.contains("computeRefund(captured, requested)"));
        assert!(ts.code.contains("if (!(result <= captured))"));

        let rs = build_pinned_regression_witness(
            "p_1",
            &trace,
            "rs",
            vec!["fn_refund".into()],
            Some("compute_refund"),
            None,
            None,
        )
        .unwrap();
        assert!(rs.code.contains("compute_refund(captured, requested)"));
        assert!(rs.code.contains("assert!(result <= captured"));
    }

    #[test]
    fn refuses_to_synthesize_vacuous_or_discarded_call_witnesses() {
        let bare_trace = CounterexampleTrace {
            runner_kind: "command".to_string(),
            probe_id: Some("p_bare".to_string()),
            property_name: Some("opaque_failure".to_string()),
            seed: None,
            minimal_input: None,
            steps: vec![],
            shrunk: false,
            invariant_violated: Some("Error: exit status 1".to_string()),
            spec_file: None,
            target_nodes: vec![],
            replay_code: None,
            raw_excerpt: None,
        };
        for lang in ["py", "ts", "rs"] {
            assert!(
                build_pinned_regression_witness("p_bare", &bare_trace, lang, vec![], None, None, None)
                    .is_err(),
                "must fail closed instead of synthesizing vacuous {lang} witness"
            );
            assert!(
                build_pinned_regression_witness(
                    "p_bare",
                    &bare_trace,
                    lang,
                    vec![],
                    Some("compute_refund"),
                    None,
                    None,
                )
                .is_err(),
                "must fail closed instead of synthesizing zero-arg discarded-call {lang} witness"
            );
        }

        let input_only_trace = CounterexampleTrace {
            minimal_input: Some("captured = 100, requested = 150".to_string()),
            invariant_violated: Some("Error: refund failed".to_string()),
            ..bare_trace.clone()
        };
        for lang in ["py", "ts", "rs"] {
            assert!(
                build_pinned_regression_witness(
                    "p_in",
                    &input_only_trace,
                    lang,
                    vec![],
                    Some("compute_refund"),
                    None,
                    None,
                )
                .is_err(),
                "must fail closed when invariant is prose instead of emitting bool-check/discarded-call {lang} witness"
            );
        }

        let vacuous_cases = [
            ("py", "assert True"),
            ("py", "assert (True), \"always passes\""),
            ("py", "assert 1 == 1"),
            ("py", "assert not False"),
            ("py", "result = compute_refund(100, 150)"),
            ("py", "result = compute_refund(100, 150)\nif isinstance(result, bool): assert result"),
            ("py", "pass"),
            ("ts", "if (!true) { throw new Error('never'); }"),
            ("ts", "if (false) { throw new Error('never'); }"),
            ("ts", "assert(true);"),
            ("ts", "const result = computeRefund(100, 150);"),
            ("ts", "const result = computeRefund(100, 150);\nif (typeof result === \"boolean\" && !result) { throw new Error('x'); }"),
            ("rs", "assert!(true);"),
            ("rs", "assert!(true, \"vacuous\");"),
            ("rs", "assert_eq!(1, 1);"),
            ("rs", "let _ = compute_refund(100, 150);"),
        ];
        for (lang, bad_code) in vacuous_cases {
            assert!(
                validate_non_vacuous_witness_code(bad_code, lang).is_err(),
                "expected vacuous {lang} code to be rejected: {bad_code}"
            );
            assert!(
                build_pinned_regression_witness(
                    "p_vac",
                    &bare_trace,
                    lang,
                    vec![],
                    Some("compute_refund"),
                    None,
                    Some(bad_code),
                )
                .is_err(),
                "expected build_pinned_regression_witness to reject vacuous custom {lang} code: {bad_code}"
            );
        }

        let valid_py = build_pinned_regression_witness(
            "p_ok",
            &bare_trace,
            "py",
            vec!["fn_refund".into()],
            Some("compute_refund"),
            None,
            Some("assert compute_refund(100, 150) <= 100"),
        )
        .unwrap();
        assert_eq!(valid_py.code, "assert compute_refund(100, 150) <= 100");
    }
}
