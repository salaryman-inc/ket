//! Layered configuration file discovery, parsing, existing-config projection, and atomic writes.

use super::catalog::{
    find_descriptor, is_forbidden_secret_key, parse_json_value, parse_str_value,
    sanitize_diagnostic_message, ConfigScope, ConfigValue, CATALOG,
};
use crate::tracks::VerificationTier;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Current schema version written to `settings.json` / machine `config.json`.
pub const CONFIG_FILE_SCHEMA_VERSION: u32 = 1;

const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// A single candidate value contributed by a configuration scope.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeEntry {
    pub scope: ConfigScope,
    /// Logical, non-sensitive source identifier (never a raw restricted host path).
    pub source_label: String,
    pub value: ConfigValue,
}

/// Filesystem locations consulted when resolving configuration layers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigPaths {
    pub machine_config: Option<PathBuf>,
    pub user_settings: Option<PathBuf>,
    pub repository_root: Option<PathBuf>,
    pub lens_root: Option<PathBuf>,
}

impl ConfigPaths {
    /// Discover standard platform and environment configuration paths for `repo_root` and `lens_root`.
    pub fn discover(
        repo_root: Option<&Path>,
        lens_root: Option<&Path>,
        env_get: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let machine_config = env_get("KET_MACHINE_CONFIG")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(default_machine_config_path(&env_get)));
        let user_settings = default_user_settings_path(&env_get);
        Self {
            machine_config,
            user_settings,
            repository_root: repo_root.map(Path::to_path_buf),
            lens_root: lens_root.map(Path::to_path_buf),
        }
    }

    /// Resolve the writable settings file path for `scope`.
    pub fn writable_path_for_scope(&self, scope: ConfigScope) -> Result<PathBuf, String> {
        match scope {
            ConfigScope::Machine => self.machine_config.clone().ok_or_else(|| {
                "No machine configuration path is available on this host.".to_string()
            }),
            ConfigScope::User => self.user_settings.clone().ok_or_else(|| {
                "Cannot determine user configuration directory. Set KET_HOME or HOME to an absolute path."
                    .to_string()
            }),
            ConfigScope::Repository => self
                .repository_root
                .as_ref()
                .map(|root| root.join(".ket").join("settings.json"))
                .ok_or_else(|| {
                    "No Ket repository found for --scope repository. Run inside a Ket workspace or pass --src."
                        .to_string()
                }),
            ConfigScope::Lens => self
                .lens_root
                .as_ref()
                .map(|root| root.join(".ket-lens").join("settings.json"))
                .ok_or_else(|| {
                    "No Ket lens found for --scope lens. Run inside a lens directory or pass --lens."
                        .to_string()
                }),
            ConfigScope::Default | ConfigScope::Env | ConfigScope::Flag => Err(format!(
                "Scope '{scope}' is read-only and cannot be modified with 'ket config set' or 'unset'."
            )),
        }
    }
}

/// Default machine-wide configuration file path.
pub fn default_machine_config_path(env_get: &impl Fn(&str) -> Option<String>) -> PathBuf {
    #[cfg(windows)]
    {
        let base = env_get("ProgramData")
            .or_else(|| env_get("PROGRAMDATA"))
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "C:\\ProgramData".to_string());
        PathBuf::from(base).join("ket").join("config.json")
    }
    #[cfg(not(windows))]
    {
        let _ = env_get;
        PathBuf::from("/etc/ket/config.json")
    }
}

/// Default per-user settings file path (`<KET_HOME>/settings.json` or `$HOME/.ket/settings.json`).
///
/// Uses `settings.json` rather than `config.json` so `$HOME/.ket/` is never mistaken for
/// an initialized Ket workspace store.
pub fn default_user_settings_path(env_get: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(ket_home) = env_get("KET_HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(ket_home);
        if p.is_absolute() {
            return Some(p.join("settings.json"));
        }
    }
    let home = env_get("HOME")
        .or_else(|| env_get("USERPROFILE"))
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)?;
    if home.is_absolute() {
        Some(home.join(".ket").join("settings.json"))
    } else {
        None
    }
}

/// Complete set of parsed candidate layers fed into the authority resolver.
#[derive(Debug, Clone, Default)]
pub struct LoadedLayers {
    pub entries: BTreeMap<String, Vec<ScopeEntry>>,
    pub repository_detected: bool,
    pub lens_detected: bool,
}

impl LoadedLayers {
    /// Append a scope entry for `key`.
    pub fn push(&mut self, key: impl Into<String>, entry: ScopeEntry) {
        self.entries.entry(key.into()).or_default().push(entry);
    }

    /// Append a per-invocation CLI flag override (validating key and value).
    pub fn push_flag(&mut self, key: &str, flag_label: &str, raw_value: &str) -> Result<(), String> {
        let desc = find_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;
        let parsed = parse_str_value(desc, raw_value)?;
        self.push(
            key,
            ScopeEntry {
                scope: ConfigScope::Flag,
                source_label: format!("flag:{flag_label}"),
                value: parsed,
            },
        );
        Ok(())
    }

    /// Append a typed per-invocation CLI flag override.
    pub fn push_flag_value(&mut self, key: &str, flag_label: &str, value: &ConfigValue) -> Result<(), String> {
        let desc = find_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;
        let validated = parse_json_value(desc, &value.to_json_value())?;
        self.push(
            key,
            ScopeEntry {
                scope: ConfigScope::Flag,
                source_label: format!("flag:{flag_label}"),
                value: validated,
            },
        );
        Ok(())
    }
}

/// Produce an actionable diagnostic when a setting key is unknown or forbidden.
pub fn unknown_key_diagnostic(key: &str) -> String {
    if is_forbidden_secret_key(key) {
        return format!(
            "Setting '{key}' refers to secret or key material and cannot be stored in plaintext configuration. Use 'ket secret', 'ket login', or external key files outside the workspace."
        );
    }
    let prefix = key.split('.').next().unwrap_or("");
    let suggestions: Vec<&str> = CATALOG
        .iter()
        .filter(|d| !prefix.is_empty() && d.key.starts_with(prefix))
        .take(5)
        .map(|d| d.key)
        .collect();
    if suggestions.is_empty() {
        format!(
            "Unknown configuration setting '{key}'. Run 'ket config list' to inspect all supported settings."
        )
    } else {
        format!(
            "Unknown configuration setting '{key}'. Related settings: {}. Run 'ket config list' for the full list.",
            suggestions.join(", ")
        )
    }
}

/// Load all file and environment configuration layers from `paths` and `env_get`.
pub fn load_all_layers(
    paths: &ConfigPaths,
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<LoadedLayers, String> {
    let mut layers = LoadedLayers::default();

    if let Some(ref machine_path) = paths.machine_config {
        if machine_path.exists() {
            let map = load_settings_file(machine_path, ConfigScope::Machine)?;
            for (k, v) in map {
                layers.push(
                    k,
                    ScopeEntry {
                        scope: ConfigScope::Machine,
                        source_label: "machine".to_string(),
                        value: v,
                    },
                );
            }
        }
    }

    if let Some(ref user_path) = paths.user_settings {
        if user_path.exists() {
            let map = load_settings_file(user_path, ConfigScope::User)?;
            for (k, v) in map {
                layers.push(
                    k,
                    ScopeEntry {
                        scope: ConfigScope::User,
                        source_label: "user".to_string(),
                        value: v,
                    },
                );
            }
        }
    }

    if let Some(ref repo_root) = paths.repository_root {
        let ket_config = repo_root.join(".ket").join("config.json");
        if ket_config.is_file() {
            layers.repository_detected = true;
            load_existing_repo_config(&ket_config, &mut layers)?;
        }
        let repo_settings = repo_root.join(".ket").join("settings.json");
        if repo_settings.exists() {
            layers.repository_detected = true;
            let map = load_settings_file(&repo_settings, ConfigScope::Repository)?;
            for (k, v) in map {
                layers.push(
                    k,
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: "repository:.ket/settings.json".to_string(),
                        value: v,
                    },
                );
            }
        }
    }

    if let Some(ref lens_root) = paths.lens_root {
        let manifest = lens_root.join(".ket-lens").join("manifest.json");
        if manifest.is_file() {
            layers.lens_detected = true;
            load_existing_lens_manifest(&manifest, &mut layers)?;
        }
        let lens_settings = lens_root.join(".ket-lens").join("settings.json");
        if lens_settings.exists() {
            layers.lens_detected = true;
            let map = load_settings_file(&lens_settings, ConfigScope::Lens)?;
            for (k, v) in map {
                layers.push(
                    k,
                    ScopeEntry {
                        scope: ConfigScope::Lens,
                        source_label: "lens:.ket-lens/settings.json".to_string(),
                        value: v,
                    },
                );
            }
        }
    }

    load_env_layer(&env_get, &mut layers)?;
    Ok(layers)
}

/// Load a structured `settings.json` or machine `config.json` file into canonical key-value pairs.
///
/// Accepts either `{ "schemaVersion": 1, "settings": { "a.b": val } }` or flat/nested JSON
/// objects at the top level, rejecting unknown keys, secret keys, symlinks, and malformed JSON.
pub fn load_settings_file(
    path: &Path,
    scope: ConfigScope,
) -> Result<BTreeMap<String, ConfigValue>, String> {
    let raw = read_bounded_regular_file(path, scope.as_str())?;
    let parsed: Value = serde_json::from_slice(&raw).map_err(|e| {
        sanitize_diagnostic_message(&format!(
            "Malformed JSON in {scope} configuration file: {e}. Fix the JSON syntax or remove the broken setting."
        ))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        format!("Invalid {scope} configuration file: expected a top-level JSON object.")
    })?;

    if let Some(sv) = obj.get("schemaVersion") {
        let version = sv.as_u64().ok_or_else(|| {
            format!("Invalid 'schemaVersion' in {scope} configuration file: expected integer {CONFIG_FILE_SCHEMA_VERSION}.")
        })?;
        if version != u64::from(CONFIG_FILE_SCHEMA_VERSION) {
            return Err(format!(
                "Unsupported schemaVersion {version} in {scope} configuration file (supported: {CONFIG_FILE_SCHEMA_VERSION}). Upgrade ket or fix schemaVersion."
            ));
        }
    }

    let mut flat = BTreeMap::new();
    if let Some(settings_val) = obj.get("settings") {
        for key in obj.keys() {
            if key != "schemaVersion" && key != "settings" {
                return Err(format!(
                    "Unexpected top-level key '{key}' alongside 'settings' in {scope} configuration file. Move settings under the 'settings' object."
                ));
            }
        }
        let settings_obj = settings_val.as_object().ok_or_else(|| {
            format!("Invalid 'settings' field in {scope} configuration file: expected a JSON object.")
        })?;
        flatten_settings_object("", settings_obj, scope, &mut flat)?;
    } else {
        let mut filtered = Map::new();
        for (k, v) in obj {
            if k != "schemaVersion" {
                filtered.insert(k.clone(), v.clone());
            }
        }
        flatten_settings_object("", &filtered, scope, &mut flat)?;
    }

    let mut validated = BTreeMap::new();
    for (key, val) in flat {
        let desc = find_descriptor(&key).ok_or_else(|| {
            format!(
                "Invalid key '{key}' in {scope} configuration: {}",
                unknown_key_diagnostic(&key)
            )
        })?;
        let typed = parse_json_value(desc, &val).map_err(|e| {
            sanitize_diagnostic_message(&format!("Malformed value in {scope} configuration: {e}"))
        })?;
        validated.insert(key, typed);
    }

    Ok(validated)
}

fn flatten_settings_object(
    prefix: &str,
    obj: &Map<String, Value>,
    scope: ConfigScope,
    out: &mut BTreeMap<String, Value>,
) -> Result<(), String> {
    for (k, v) in obj {
        let full_key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        if let Value::Object(nested) = v {
            if find_descriptor(&full_key).is_some() {
                return Err(format!(
                    "Invalid object value for scalar setting '{full_key}' in {scope} configuration."
                ));
            }
            flatten_settings_object(&full_key, nested, scope, out)?;
        } else if out.insert(full_key.clone(), v.clone()).is_some() {
            return Err(format!(
                "Duplicate setting '{full_key}' in {scope} configuration file."
            ));
        }
    }
    Ok(())
}

fn inspect_regular_file(path: &Path, label: &str) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        sanitize_diagnostic_message(&format!("Failed to inspect {label} configuration file: {e}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to read symlinked {label} configuration file. Replace it with a regular file."
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "Invalid {label} configuration path: expected a regular file."
        ));
    }
    Ok(meta)
}

fn read_bounded_regular_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let meta = inspect_regular_file(path, label)?;
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "{label} configuration file exceeds the {MAX_CONFIG_FILE_BYTES}-byte safety limit."
        ));
    }
    fs::read(path).map_err(|e| {
        sanitize_diagnostic_message(&format!("Failed to read {label} configuration file: {e}"))
    })
}

/// Project existing `.ket/config.json` fields into canonical repository configuration entries.
///
/// Only non-sensitive policy, track, verification, and export settings are projected; keys,
/// trust anchors, webhook URLs, and opaque paths are never exposed.
fn load_existing_repo_config(path: &Path, layers: &mut LoadedLayers) -> Result<(), String> {
    let raw = read_bounded_regular_file(path, "repository .ket/config.json")?;
    let doc: Value = serde_json::from_slice(&raw).map_err(|e| {
        sanitize_diagnostic_message(&format!(
            "Malformed JSON in repository .ket/config.json: {e}. Run 'ket fsck' or repair .ket/config.json."
        ))
    })?;
    let obj = doc.as_object().ok_or_else(|| {
        "Malformed repository .ket/config.json: expected a top-level JSON object.".to_string()
    })?;
    let src = "repository:.ket/config.json";

    if let Some(version) = obj.get("version").and_then(Value::as_u64) {
        if version != 1 {
            return Err(format!(
                "Unsupported repository .ket/config.json version {version}. Upgrade ket."
            ));
        }
    }

    if let Some(req_goals) = obj.get("requireExplicitGoals").and_then(Value::as_bool) {
        if req_goals {
            layers.push(
                "repo.requireExplicitGoals",
                ScopeEntry {
                    scope: ConfigScope::Repository,
                    source_label: src.to_string(),
                    value: ConfigValue::Bool(true),
                },
            );
        }
    }

    if let Some(tracks) = obj.get("tracks").and_then(Value::as_object) {
        if let Some(landing) = tracks.get("defaultLanding").and_then(Value::as_str) {
            if !landing.trim().is_empty() {
                layers.push(
                    "tracks.defaultLanding",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::String(landing.trim().to_string()),
                    },
                );
            }
        }
        if let Some(base) = tracks.get("defaultProposalBase").and_then(Value::as_str) {
            if !base.trim().is_empty() {
                layers.push(
                    "tracks.defaultProposalBase",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::String(base.trim().to_string()),
                    },
                );
            }
        }
        if let Some(defs) = tracks.get("definitions").and_then(Value::as_object) {
            let mut any_approval = false;
            let mut max_tier = VerificationTier::None;
            for def in defs.values().filter_map(Value::as_object) {
                if def.get("requireApproval").and_then(Value::as_bool) == Some(true) {
                    any_approval = true;
                }
                if let Some(raw_tier) = def.get("minVerificationTier").and_then(Value::as_str) {
                    let parsed = VerificationTier::parse(raw_tier).map_err(|e| {
                        format!("Malformed track policy in .ket/config.json: {e}")
                    })?;
                    if parsed > max_tier {
                        max_tier = parsed;
                    }
                }
            }
            if any_approval {
                layers.push(
                    "policy.requireIndependentApproval",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::Bool(true),
                    },
                );
            }
            if !max_tier.is_none() {
                layers.push(
                    "policy.minVerificationTier",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::String(max_tier.as_str().to_string()),
                    },
                );
            }
        }
    }

    if let Some(tests) = obj.get("tests").and_then(Value::as_object) {
        let has_runners = tests
            .get("runners")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        let has_probes = tests
            .get("probes")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let has_behavioral = tests
            .get("behavioralProbes")
            .or_else(|| tests.get("behavioral_probes"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if has_runners || has_probes || has_behavioral {
            layers.push(
                "repo.requireTests",
                ScopeEntry {
                    scope: ConfigScope::Repository,
                    source_label: src.to_string(),
                    value: ConfigValue::Bool(true),
                },
            );
        }
    }

    if obj
        .get("formatters")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
    {
        layers.push(
            "repo.requireFormatters",
            ScopeEntry {
                scope: ConfigScope::Repository,
                source_label: src.to_string(),
                value: ConfigValue::Bool(true),
            },
        );
    }

    if let Some(git_export) = obj.get("gitExport").and_then(Value::as_object) {
        if let Some(raw_policy) = git_export.get("bodyOnlyPolicy").and_then(Value::as_str) {
            let normalized = normalize_kebab(raw_policy);
            if let Some(desc) = find_descriptor("gitExport.bodyOnlyPolicy") {
                let parsed = parse_str_value(desc, &normalized)?;
                layers.push(
                    "gitExport.bodyOnlyPolicy",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: parsed,
                    },
                );
            }
        }
        if let Some(blob) = git_export.get("blobPolicy").and_then(Value::as_object) {
            if let Some(max_bytes) = blob.get("maxBlobBytes").and_then(Value::as_u64) {
                layers.push(
                    "gitExport.maxBlobBytes",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::U64(max_bytes),
                    },
                );
            }
            if let Some(raw_mode) = blob.get("oversizedMode").and_then(Value::as_str) {
                let normalized = normalize_kebab(raw_mode);
                if let Some(desc) = find_descriptor("gitExport.oversizedBlobMode") {
                    let parsed = parse_str_value(desc, &normalized)?;
                    layers.push(
                        "gitExport.oversizedBlobMode",
                        ScopeEntry {
                            scope: ConfigScope::Repository,
                            source_label: src.to_string(),
                            value: parsed,
                        },
                    );
                }
            }
        }
    }

    if let Some(sup) = obj.get("superposition").and_then(Value::as_object) {
        if let Some(timeout) = sup.get("escalationTimeoutSecs").and_then(Value::as_u64) {
            if timeout > 0 {
                layers.push(
                    "policy.superpositionEscalationTimeoutSecs",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::U64(timeout),
                    },
                );
            }
        }
        if let Some(attempts) = sup.get("maxFailedAttempts").and_then(Value::as_u64) {
            if attempts > 0 {
                layers.push(
                    "policy.superpositionMaxFailedAttempts",
                    ScopeEntry {
                        scope: ConfigScope::Repository,
                        source_label: src.to_string(),
                        value: ConfigValue::U64(attempts),
                    },
                );
            }
        }
    }

    Ok(())
}

fn normalize_kebab(raw: &str) -> String {
    raw.trim().replace('_', "-").to_ascii_lowercase()
}

/// Project safe, non-sensitive identity correlation fields from `.ket-lens/manifest.json`.
///
/// Restricted paths (`keyFile`, `certFile`, `storeRoot`, `sourceDir`) are intentionally omitted.
///
/// The manifest is workspace state that grows with the number of tracked files, so it is
/// stream-parsed for the identity fields only instead of being held to the config file size limit.
fn load_existing_lens_manifest(path: &Path, layers: &mut LoadedLayers) -> Result<(), String> {
    #[derive(serde::Deserialize)]
    struct LensIdentityFields {
        #[serde(rename = "actorId")]
        actor: Option<Value>,
        #[serde(rename = "goalId")]
        goal: Option<Value>,
        #[serde(rename = "sessionId")]
        session: Option<Value>,
    }

    struct LensIdentityVisitor;

    impl<'de> serde::de::Visitor<'de> for LensIdentityVisitor {
        type Value = LensIdentityFields;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a top-level JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    inspect_regular_file(path, "lens .ket-lens/manifest.json")?;
    let file = fs::File::open(path).map_err(|e| {
        sanitize_diagnostic_message(&format!(
            "Failed to read lens .ket-lens/manifest.json configuration file: {e}"
        ))
    })?;
    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::new(file));
    let fields = serde::Deserializer::deserialize_map(&mut de, LensIdentityVisitor)
        .and_then(|fields| de.end().map(|()| fields))
        .map_err(|e| {
            if e.is_data() {
                "Malformed lens .ket-lens/manifest.json: expected a top-level JSON object."
                    .to_string()
            } else {
                sanitize_diagnostic_message(&format!(
                    "Malformed JSON in lens .ket-lens/manifest.json: {e}."
                ))
            }
        })?;
    let src = "lens:.ket-lens/manifest.json";

    for (field, setting_key) in [
        (&fields.actor, "lens.actorId"),
        (&fields.goal, "lens.goalId"),
        (&fields.session, "lens.sessionId"),
    ] {
        if let Some(val) = field.as_ref().and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if let Some(desc) = find_descriptor(setting_key) {
                    let parsed = parse_str_value(desc, trimmed)?;
                    layers.push(
                        setting_key,
                        ScopeEntry {
                            scope: ConfigScope::Lens,
                            source_label: src.to_string(),
                            value: parsed,
                        },
                    );
                }
            }
        }
    }

    Ok(())
}

fn load_env_layer(
    env_get: &impl Fn(&str) -> Option<String>,
    layers: &mut LoadedLayers,
) -> Result<(), String> {
    if let Some(no_color) = env_get("NO_COLOR") {
        if !no_color.is_empty() {
            layers.push(
                "output.color",
                ScopeEntry {
                    scope: ConfigScope::Env,
                    source_label: "env:NO_COLOR".to_string(),
                    value: ConfigValue::String("never".to_string()),
                },
            );
        }
    }

    for desc in CATALOG {
        let Some(var_name) = desc.env_var else {
            continue;
        };
        let Some(raw) = env_get(var_name) else {
            continue;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let parsed = parse_str_value(desc, &raw).map_err(|e| {
            sanitize_diagnostic_message(&format!(
                "Invalid environment variable {var_name}: {e}"
            ))
        })?;
        layers.push(
            desc.key,
            ScopeEntry {
                scope: ConfigScope::Env,
                source_label: format!("env:{var_name}"),
                value: parsed,
            },
        );
    }

    Ok(())
}

/// Atomically persist a canonical `settings.json` / machine `config.json` map.
pub fn save_settings_file(
    path: &Path,
    scope: ConfigScope,
    settings: &BTreeMap<String, ConfigValue>,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write to symlinked {scope} configuration file."
            ));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            sanitize_diagnostic_message(&format!(
                "Failed to create directory for {scope} configuration: {e}"
            ))
        })?;
    }

    let mut settings_map = Map::new();
    for (k, v) in settings {
        settings_map.insert(k.clone(), v.to_json_value());
    }
    let payload = serde_json::json!({
        "schemaVersion": CONFIG_FILE_SCHEMA_VERSION,
        "settings": settings_map,
    });
    let mut bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("Failed to serialize {scope} configuration: {e}"))?;
    bytes.push(b'\n');

    write_file_atomic(path, &bytes, scope)
}

fn write_file_atomic(path: &Path, bytes: &[u8], scope: ConfigScope) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}"));

    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| {
            sanitize_diagnostic_message(&format!(
                "Failed to stage {scope} configuration write: {e}"
            ))
        })?;
    file.write_all(bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        sanitize_diagnostic_message(&format!("Failed to write {scope} configuration: {e}"))
    })?;
    file.sync_all().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        sanitize_diagnostic_message(&format!("Failed to flush {scope} configuration: {e}"))
    })?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if scope == ConfigScope::User {
            0o600
        } else {
            0o644
        };
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        sanitize_diagnostic_message(&format!(
            "Failed to commit {scope} configuration file: {e}"
        ))
    })?;
    Ok(())
}
