//! Portable signed package requirements and a separate machine-local publisher policy.
mod repository;
use crate::write_atomic;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ket_crypto::ActorKeyPair;
use ket_lang::{sha512_hex, ExternalLanguagePluginPin};
pub use repository::*;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;
const LIMIT: u64 = 128 * 1024 * 1024;
const LOCK: &str = ".ket/plugins.lock.json";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Artifact {
    pub file: String,
    pub sha512: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Package {
    pub id: String,
    pub version: Version,
    pub protocol: String,
    pub semantic_schema: u32,
    pub storage_version: u32,
    pub capabilities: BTreeSet<String>,
    pub extensions: Vec<String>,
    pub media_types: Vec<String>,
    pub signatures: Vec<String>,
    pub platforms: BTreeMap<String, Artifact>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub package: Package,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Source {
    url: String,
    key: String,
    index: Vec<Release>,
    #[serde(default)]
    grants: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub source: String,
    pub release: Release,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    pub packages: BTreeMap<String, Requirement>,
}

#[derive(Debug)]
pub struct Manager {
    home: PathBuf,
    sources: BTreeMap<String, Source>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn load<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(err),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(err(e)),
    }
}
fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    write_atomic(path, &serde_json::to_vec_pretty(value).map_err(err)?)
}

fn http(name: &str, target: &str, accept: &str) -> Result<Vec<u8>> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .build()
        .new_agent();
    let mut request = agent.get(target).header("Accept", accept);
    if let Ok(token) = env::var(format!("KET_PLUGIN_TOKEN_{name}")) {
        if !target.starts_with("https://") {
            return Err("Plugin credentials require HTTPS".into());
        }
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    request
        .call()
        .map_err(err)?
        .body_mut()
        .with_config()
        .limit(LIMIT)
        .read_to_vec()
        .map_err(err)
}

fn fetch(name: &str, url: &str, file: &str) -> Result<Vec<u8>> {
    if let Some(oci) = url.strip_prefix("oci://") {
        let (host, repo) = oci
            .split_once('/')
            .ok_or("Expected oci://host/repository")?;
        let base = format!("https://{host}/v2/{repo}");
        let bytes = http(
            name,
            &format!("{base}/manifests/ket"),
            "application/vnd.oci.image.manifest.v1+json",
        )?;
        let manifest: serde_json::Value = serde_json::from_slice(&bytes).map_err(err)?;
        let digest = manifest["layers"]
            .as_array()
            .ok_or("Missing OCI layers")?
            .iter()
            .find(|l| l["annotations"]["org.opencontainers.image.title"] == file)
            .and_then(|l| l["digest"].as_str())
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|d| d.len() == 64 && hex::decode(d).is_ok())
            .ok_or_else(|| format!("Missing OCI layer {file}"))?;
        let blob = http(
            name,
            &format!("{base}/blobs/sha256:{digest}"),
            "application/octet-stream",
        )?;

        if hex::encode(sha2::Sha256::digest(&blob)) != digest {
            return Err("OCI layer digest mismatch".into());
        }
        return Ok(blob);
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        return http(
            name,
            &format!("{}/{file}", url.trim_end_matches('/')),
            "application/octet-stream",
        );
    }
    let mut bytes = vec![];
    fs::File::open(Path::new(url).join(file))
        .map_err(err)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > usize::try_from(LIMIT).unwrap() {
        return Err("Plugin size limit exceeded".into());
    }
    Ok(bytes)
}

fn host() -> String {
    format!("{}-{}", env::consts::OS, env::consts::ARCH)
}

impl Package {
    /// Domain-separated canonical publisher payload.
    pub fn payload(&self) -> Result<Vec<u8>> {
        let mut data = b"ket.package/v1\0".to_vec();
        serde_json::to_writer(&mut data, self).map_err(err)?;
        Ok(data)
    }
    pub(crate) fn artifact(&self) -> Result<&Artifact> {
        self.artifact_for(&host())
    }
    pub fn artifact_for(&self, platform: &str) -> Result<&Artifact> {
        self.platforms
            .get(platform)
            .or_else(|| self.platforms.get("any"))
            .ok_or_else(|| format!("No {platform} build of {}", self.id))
    }
    fn valid_layout(&self) -> bool {
        if !self
            .capabilities
            .contains(ket_lang::plugin::resource::LAYOUT)
        {
            return true;
        }
        self.capabilities.contains("resource")
            && self.protocol == ket_lang::plugin::V2
            && self.semantic_schema == 1
            && self.storage_version == 1
            && self.media_types.is_empty()
            && self.signatures.is_empty()
            && matches!(self.id.as_str(), "markdown" | "structured")
            && ket_lang::create_default_resource_registry()
                .get_adapter(&self.id)
                .is_ok_and(|adapter| {
                    let extensions = adapter.extensions();
                    extensions.len() == self.extensions.len()
                        && extensions
                            .iter()
                            .all(|ext| self.extensions.iter().any(|e| e == ext))
                })
    }

    pub(crate) fn matches(&self, path: &str, bytes: &[u8]) -> bool {
        self.extensions
            .iter()
            .any(|ext| path.to_ascii_lowercase().ends_with(ext))
            || self
                .media_types
                .contains(&ket_lang::infer_media_type(path, bytes))
            || self
                .signatures
                .iter()
                .any(|s| hex::decode(s).is_ok_and(|prefix| bytes.starts_with(&prefix)))
    }
}

impl Source {
    fn verify(&self, r: &Release) -> Result<()> {
        let p = &r.package;
        let payload = p.payload()?;
        let valid = if let Some(key) = self.key.strip_prefix("lms:") {
            ket_crypto::lms::verify_lms_signature(
                &B64.decode(key).map_err(err)?,
                &payload,
                &B64.decode(&r.signature).map_err(err)?,
            )
        } else {
            let key = ActorKeyPair {
                actor_id: "publisher".into(),
                algorithm: "ML-DSA-87".into(),
                public_key_b64: self.key.clone(),
                private_key_b64: None,
            };
            key.validate_public()?;
            key.verify_bytes(&payload, &r.signature)
        };
        if !valid {
            return Err(format!("Invalid publisher signature for {}", p.id));
        }
        if !safe(&p.id)
            || !p.valid_layout()
            || p.extensions
                .iter()
                .any(|e| !e.starts_with('.') || !safe(&e[1..]) || e.contains(char::is_uppercase))
            || p.signatures
                .iter()
                .any(|s| s.is_empty() || s.len() > 8192 || hex::decode(s).is_err())
            || p.platforms
                .values()
                .any(|a| !safe(&a.file) || a.sha512.len() != 128 || hex::decode(&a.sha512).is_err())
            || p.capabilities.is_empty()
            || p.capabilities.iter().any(|c| {
                !matches!(
                    c.as_str(),
                    "language"
                        | "resource"
                        | ket_lang::plugin::resource::LAYOUT
                        | "resource.diff"
                        | "resource.inspect"
                        | "codec"
                        | "migrate"
                        | ket_lang::test_runner::TEST_RUNNER_CAPABILITY
                )
            })
            || (p.capabilities.contains("language") && p.extensions.is_empty())
        {
            return Err(format!("Malformed package {}", p.id));
        }
        Ok(())
    }
    fn refresh(&mut self, name: &str) -> Result<()> {
        let bytes = fetch(name, &self.url, "index.json")?;
        let releases: Vec<Release> = serde_json::from_slice(&bytes).map_err(err)?;
        for r in &releases {
            self.verify(r)?;
        }
        self.index = releases;
        Ok(())
    }
}

impl Lock {
    pub fn read(root: &Path) -> Result<Self> {
        let path = root.join(LOCK);
        if !path.exists() {
            return Ok(Self::default());
        }
        let wire: LockFile = serde_json::from_slice(&fs::read(path).map_err(err)?).map_err(err)?;
        if wire.schema_version != 1 {
            return Err("Unsupported plugin lock version".into());
        }
        Ok(wire.lock)
    }
    pub fn save(&self, root: &Path) -> Result<()> {
        if root.join(".ket").is_symlink() {
            return Err("Unsafe plugin lock directory".into());
        }
        write_atomic(&root.join(LOCK), self.encode()?.as_bytes())
    }
    pub(crate) fn encode(&self) -> Result<String> {
        serde_json::to_string_pretty(&LockFile {
            schema_version: 1,
            lock: self.clone(),
        })
        .map_err(err)
    }
    pub fn add(&mut self, req: Requirement) {
        self.packages.insert(req.release.package.id.clone(), req);
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockFile {
    schema_version: u32,
    lock: Lock,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    revoked: BTreeSet<String>,
    publishers: Option<BTreeSet<String>>,
    capabilities: Option<BTreeSet<String>>,
    deny_migration_exclusions: bool,
}

impl Manager {
    pub(crate) fn migration_worker(
        &self,
        req: &Requirement,
    ) -> Result<ket_lang::ExternalPluginAdapter> {
        let p = &req.release.package;
        if !p.capabilities.contains("migrate") {
            return Err("Migration hook not approved".into());
        }
        ket_lang::ExternalPluginAdapter::new_resource(
            ExternalLanguagePluginPin {
                id: p.id.clone(),
                extensions: p.extensions.clone(),
                expected_sha512: p.artifact()?.sha512.clone(),
                entry_path: self.validate(req)?.display().to_string(),
            },
            ket_lang::SandboxPolicy::default().with_unsafe_allow_unsandboxed(false),
        )
    }

    pub(crate) fn migration_policy(&self, exclusions: bool) -> Result<String> {
        let mut bytes = Vec::new();
        let mut files = vec![self.home.join("policy.json")];
        if let Some(path) = env::var_os("KET_ORG_PLUGIN_POLICY") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err("Expected absolute organization policy path".into());
            }
            files.push(path);
        }
        for (i, path) in files.iter().enumerate() {
            if i == 0 && !path.exists() {
                continue;
            }
            let data = fs::read(path).map_err(err)?;
            let policy: Policy = serde_json::from_slice(&data).map_err(err)?;
            if exclusions && policy.deny_migration_exclusions {
                return Err("Policy denies migration exclusions".into());
            }
            bytes.push(sha512_hex(&data));
        }
        Ok(sha512_hex(bytes.join(",").as_bytes()))
    }

    fn publisher(&self, source: &str) -> Result<String> {
        Ok(sha512_hex(
            self.sources
                .get(source)
                .ok_or_else(|| format!("Untrusted plugin source {source}"))?
                .key
                .as_bytes(),
        ))
    }
    fn check_publisher(&self, source: &str, expected: &str) -> Result<()> {
        if self.publisher(source)? != expected {
            return Err(format!("Publisher mismatch for {source}"));
        }
        Ok(())
    }
    fn check_policy(&self, req: &Requirement, platform: &str) -> Result<()> {
        let mut policies = vec![load::<Policy>(&self.home.join("policy.json"))?];
        if let Some(path) = env::var_os("KET_ORG_PLUGIN_POLICY") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err("Expected absolute organization policy path".into());
            }
            policies.push(serde_json::from_slice(&fs::read(path).map_err(err)?).map_err(err)?);
        }
        let publisher = self.publisher(&req.source)?;
        let p = &req.release.package;
        for policy in policies {
            if policy.publishers.is_some_and(|s| !s.contains(&publisher))
                || policy
                    .capabilities
                    .is_some_and(|s| !p.capabilities.is_subset(&s))
                || policy.revoked.contains(&format!("{}@{}", p.id, p.version))
                || policy.revoked.contains(&p.artifact_for(platform)?.sha512)
            {
                return Err(format!("Blocked or revoked plugin {}@{}", p.id, p.version));
            }
        }
        Ok(())
    }
    fn download(&self, req: &Requirement, a: &Artifact) -> Result<Vec<u8>> {
        fetch(&req.source, &self.sources[&req.source].url, &a.file).or_else(|error| {
            let mirrors: BTreeMap<String, String> = load(&self.home.join("mirrors.json"))?;
            let Some(url) = mirrors.get(&req.source) else {
                return Err(error);
            };
            fetch(&format!("mirror_{}", req.source), url, &a.sha512)
        })
    }

    pub fn open() -> Result<Self> {
        let home = env::var_os("KET_HOME")
            .map(PathBuf::from)
            .or_else(|| env::home_dir().map(|p| p.join(".ket")))
            .filter(|p| p.is_absolute())
            .ok_or("Set absolute KET_HOME")?
            .join("plugins");
        let mut sources: BTreeMap<String, Source> = load(&home.join("sources.json"))?;
        for src in sources.values_mut() {
            src.grants.get_or_insert_with(|| {
                src.index
                    .iter()
                    .flat_map(|r| r.package.capabilities.iter().cloned())
                    .collect()
            });
        }
        Ok(Self { home, sources })
    }
    pub fn sources(&self) -> impl Iterator<Item = (&str, &str)> {
        self.sources
            .iter()
            .map(|(k, v)| (k.as_str(), v.url.as_str()))
    }
    pub fn source(&mut self, name: String, value: Option<(String, String)>) -> Result<()> {
        if !safe(&name) {
            return Err("Invalid publisher name".into());
        }
        if let Some((url, key)) = value {
            if self.sources.contains_key(&name) {
                return Err("Remove existing source before replacing trust".into());
            }
            if name == "official" && option_env!("KET_PUBLISHER_ROOT") != Some(key.as_str()) {
                return Err("Official publisher root unavailable or mismatched".into());
            }
            if url.contains("://")
                && !["https://", "http://", "oci://"]
                    .iter()
                    .any(|scheme| url.starts_with(scheme))
            {
                return Err("Unsupported plugin source URL".into());
            }
            if url.contains("://") && url.contains(['@', '?', '#']) {
                return Err("Use a source-scoped plugin token instead of URL credentials".into());
            }
            let url = if url.contains("://") {
                url
            } else {
                fs::canonicalize(url).map_err(err)?.display().to_string()
            };
            let mut src = Source {
                url,
                key,
                index: vec![],
                grants: None,
            };
            src.refresh(&name)?;
            src.grants = Some(
                src.index
                    .iter()
                    .flat_map(|r| r.package.capabilities.iter().cloned())
                    .collect(),
            );
            self.sources.insert(name, src);
        } else {
            self.sources.remove(&name).ok_or("Unknown plugin source")?;
        }
        save(&self.home.join("sources.json"), &self.sources)
    }
    pub fn refresh(&mut self) -> Result<()> {
        for (name, src) in &mut self.sources {
            src.refresh(name)?;
        }
        save(&self.home.join("sources.json"), &self.sources)
    }
    fn catalog(&self) -> impl Iterator<Item = Requirement> + '_ {
        self.sources.iter().flat_map(|(name, source)| {
            source.index.iter().map(move |release| Requirement {
                source: name.clone(),
                release: release.clone(),
            })
        })
    }
    pub fn select(&self, spec: &str, digest: Option<&str>) -> Result<Requirement> {
        let (id, version) = spec
            .split_once('@')
            .map_or((spec, None), |(id, v)| (id, Some(v)));
        let mut hits: Vec<_> = self
            .catalog()
            .filter(|r| {
                let p = &r.release.package;
                p.id == id
                    && version.is_none_or(|v| p.version.to_string() == v)
                    && digest.is_none_or(|d| p.artifact().is_ok_and(|a| a.sha512 == d))
            })
            .collect();
        hits.sort_by(|a, b| a.release.package.version.cmp(&b.release.package.version));
        let chosen = hits
            .pop()
            .ok_or_else(|| format!("No trusted plugin for {spec}"))?;
        if hits.iter().any(|h| {
            h.source != chosen.source || h.release.package.version == chosen.release.package.version
        }) {
            return Err(format!("Ambiguous publisher/version for {spec}"));
        }
        self.validate(&chosen)?;
        Ok(chosen)
    }
    fn validate(&self, req: &Requirement) -> Result<PathBuf> {
        self.validate_for(req, &host())
    }
    fn validate_for(&self, req: &Requirement, platform: &str) -> Result<PathBuf> {
        if !safe(&req.source) {
            return Err("Invalid plugin source".into());
        }
        let src = self
            .sources
            .get(&req.source)
            .ok_or_else(|| format!("Untrusted plugin source {}", req.source))?;
        if req.source == "official" && option_env!("KET_PUBLISHER_ROOT") != Some(src.key.as_str()) {
            return Err("Invalid official publisher root".into());
        }
        src.verify(&req.release)?;
        self.check_policy(req, platform)?;
        if src
            .grants
            .as_ref()
            .is_some_and(|grants| !req.release.package.capabilities.is_subset(grants))
        {
            return Err(format!(
                "Unapproved capability for {}",
                req.release.package.id
            ));
        }
        let p = &req.release.package;
        if !matches!(p.protocol.as_str(), "ket.plugin/v1" | "ket.plugin/v2")
            || p.semantic_schema == 0
            || (p.semantic_schema != 1 && p.protocol != ket_lang::plugin::V2)
            || p.storage_version != 1
        {
            return Err(format!("Incompatible plugin pin {}", p.id));
        }
        let a = p.artifact_for(platform)?;
        Ok(self.home.join(&p.id).join(&a.sha512).join(&a.file))
    }
    /// Select only matching paths. Repository pins win over catalog suggestions.
    pub fn detect(
        &self,
        root: &Path,
        lock: &Lock,
        paths: &[String],
        discover: bool,
    ) -> Result<Lock> {
        self.detect_excluding(root, lock, paths, discover, &BTreeSet::new())
    }
    pub fn detect_excluding(
        &self,
        root: &Path,
        lock: &Lock,
        paths: &[String],
        discover: bool,
        opaque: &BTreeSet<String>,
    ) -> Result<Lock> {
        let mut needed = Lock::default();
        for (id, r) in &lock.packages {
            if &r.release.package.id != id {
                return Err("Plugin lock identity mismatch".into());
            }
        }
        let registry = ket_lang::create_default_language_registry();
        let catalog: Vec<_> = if discover {
            self.catalog().collect()
        } else {
            vec![]
        };
        for abs in ket_lang::project_files(root)? {
            let rel = abs
                .strip_prefix(root)
                .map_err(err)?
                .to_string_lossy()
                .replace('\\', "/");
            if rel == FILE
                || opaque.contains(&rel)
                || (!paths.is_empty() && !paths.iter().any(|p| Path::new(&rel).starts_with(p)))
            {
                continue;
            }
            let mut prefix = vec![];
            fs::File::open(abs)
                .map_err(err)?
                .take(4096)
                .read_to_end(&mut prefix)
                .map_err(err)?;
            let mut matches = lock
                .packages
                .values()
                .filter(|r| r.release.package.matches(&rel, &prefix));
            if let Some(req) = matches.next() {
                if matches.next().is_some() {
                    return Err(format!("Ambiguous pinned handlers for {rel}"));
                }
                needed.add(req.clone());
            } else if discover {
                let claimed = registry.claims_path(&rel, &prefix);
                let ids: BTreeSet<_> = catalog
                    .iter()
                    .filter(|r| {
                        (!claimed
                            || ket_lang::official::matches_package(
                                &r.release.package.id,
                                &r.release.package.extensions,
                            ))
                            && !lock.packages.contains_key(&r.release.package.id)
                            && r.release.package.matches(&rel, &prefix)
                    })
                    .map(|r| &r.release.package.id)
                    .collect();
                if ids.len() > 1 {
                    return Err(format!("Ambiguous plugins for {rel}: {ids:?}"));
                }
                if let Some(id) = ids.first() {
                    let chosen = self.select(id, None)?;
                    if chosen.release.package.matches(&rel, &prefix) {
                        needed.add(chosen);
                    }
                }
            }
        }
        Ok(needed)
    }
    pub fn resolve(&self, lock: &Lock, offline: bool) -> Result<Vec<ExternalLanguagePluginPin>> {
        self.resolve_for(lock, offline, &host())
    }
    /// Prefetch a target platform without executing it on the build host.
    pub fn resolve_for(
        &self,
        lock: &Lock,
        offline: bool,
        platform: &str,
    ) -> Result<Vec<ExternalLanguagePluginPin>> {
        let mut pins = vec![];
        let mut missing = vec![];
        let mut extensions = BTreeSet::new();
        let registry = ket_lang::create_default_language_registry();
        for (id, req) in &lock.packages {
            let path = self.validate_for(req, platform)?;
            let p = &req.release.package;
            if p.id != *id {
                return Err("Plugin lock identity mismatch".into());
            }
            let a = p.artifact_for(platform)?;
            if !path.try_exists().map_err(err)? {
                if offline {
                    missing.push(format!("{id}@{}", p.version));
                    continue;
                }
                let bytes = self.download(req, a)?;
                if sha512_hex(&bytes) != a.sha512 {
                    return Err(format!("SHA-512 mismatch for {id}"));
                }
                write_atomic(&path, &bytes)?;
            }
            if sha512_hex(&fs::read(&path).map_err(err)?) != a.sha512 {
                return Err(format!("SHA-512 mismatch for cached {id}"));
            }
            if p.capabilities.contains("language") {
                let replaces = ket_lang::official::matches_package(id, &p.extensions);
                if (registry.has_adapter(id) && !replaces)
                    || p.extensions.iter().any(|e| {
                        (!replaces && registry.language_for_path(&format!("file{e}")).is_some())
                            || !extensions.insert(e)
                    })
                {
                    return Err(format!("Ambiguous language handler {id}"));
                }
                pins.push(ExternalLanguagePluginPin {
                    id: id.clone(),
                    extensions: p.extensions.clone(),
                    expected_sha512: a.sha512.clone(),
                    entry_path: path.display().to_string(),
                });
            }
        }
        if !missing.is_empty() {
            return Err(format!("Missing offline plugins: {}", missing.join(", ")));
        }
        Ok(pins)
    }
    pub fn bundle(&self, lock: &Lock, out: &Path) -> Result<()> {
        self.resolve(lock, true)?;
        let mut groups: BTreeMap<&str, Vec<&Release>> = BTreeMap::new();
        let mut names = BTreeSet::new();
        for r in lock.packages.values() {
            let dir = out.join(&r.source);
            let a = r.release.package.artifact()?;
            if a.file == "index.json" || !names.insert((&r.source, &a.file)) {
                return Err("Conflicting bundle filenames".into());
            }
            let bytes = fs::read(self.validate(r)?).map_err(err)?;
            if sha512_hex(&bytes) != a.sha512 {
                return Err("Cache changed while bundling".into());
            }
            write_atomic(&dir.join(&a.file), &bytes)?;
            groups.entry(&r.source).or_default().push(&r.release);
        }
        for (name, index) in groups {
            save(&out.join(name).join("index.json"), &index)?;
        }
        lock.save(out)
    }
}

pub fn offline() -> bool {
    env::var_os("KET_OFFLINE").as_deref() == Some("1".as_ref())
}

pub fn register_lock(
    registry: &mut ket_lang::LanguageRegistry,
    lock: &Lock,
    offline: bool,
) -> Result<()> {
    register_packages(registry, lock, offline, None)
}

fn register_resources(
    registry: &mut ket_lang::LanguageRegistry,
    lock: &Lock,
    offline: bool,
    contract: Option<&(std::sync::Arc<Contract>, Operation)>,
) -> Result<()> {
    use ket_lang::plugin::resource::{identity, Handler};
    use std::sync::{Arc, Mutex};
    let mut resources = None;
    for (id, req) in &lock.packages {
        let p = &req.release.package;
        if !p
            .capabilities
            .iter()
            .any(|c| c.starts_with("resource") || c == "codec")
        {
            continue;
        }
        let op = contract.map_or(Operation::Edit, |(_, op)| *op);
        if matches!(op, Operation::Project | Operation::Decode) {
            continue;
        }
        let mut grants = p.capabilities.clone();
        let mut selected = op;
        if let Some((c, _)) = contract {
            let d = &c.manifest[id];
            if !d.operations.contains_key(&op) && op == Operation::Edit {
                selected = Operation::View;
            }
            let Some(allowed) = d.operations.get(&selected) else {
                continue;
            };
            grants.clone_from(allowed);
        }
        let author = selected != Operation::View
            && (grants.contains("resource") || grants.contains("codec"));
        if p.protocol != ket_lang::plugin::V2 {
            return Err(format!("Resource {id} requires ket.plugin/v2"));
        }
        let route = p.clone();
        let req = req.clone();
        let binding = contract.map(|(c, _)| Arc::clone(c));
        let cache: Mutex<Option<Arc<Handler>>> = Mutex::new(None);
        let resources = resources.get_or_insert_with(ket_lang::create_default_resource_registry);
        let load = move || {
            let p = &req.release.package;
            let mut cached = cache.lock().map_err(err)?;
            let manager = Manager::open()?;
            if let Some(c) = &binding {
                c.acquire_id(&p.id, selected, offline || cached.is_some())?;
                manager.check_publisher(&req.source, &c.manifest[&p.id].publisher)?;
            }
            if binding.is_none() || selected == Operation::View {
                let mut one = Lock::default();
                one.add(req.clone());
                manager.resolve(&one, offline || cached.is_some())?;
            }
            if let Some(h) = cached.as_ref() {
                return Ok(Arc::clone(h));
            }
            let pin = ExternalLanguagePluginPin {
                id: p.id.clone(),
                extensions: p.extensions.clone(),
                expected_sha512: p.artifact()?.sha512.clone(),
                entry_path: manager.validate(&req)?.display().to_string(),
            };
            let worker = ket_lang::ExternalPluginAdapter::new_resource(
                pin,
                ket_lang::SandboxPolicy::default(),
            )?;
            let h = Arc::new(Handler::new(
                worker,
                p.semantic_schema,
                p.storage_version,
                &grants,
            )?);
            if author && grants.contains("resource") && !h.supports("ingest") {
                return Err("Semantic pin requires ingest. Declare resource.diff or resource.inspect for optional views".into());
            }
            *cached = Some(Arc::clone(&h));
            Ok(h)
        };
        let owner = if p.capabilities.contains(ket_lang::plugin::resource::LAYOUT) {
            id.clone()
        } else {
            identity(id, p.semantic_schema)
        };
        if author && !p.capabilities.contains("resource") {
            resources.mark_codec_only(&owner);
        }
        resources.register_plugin(
            owner,
            author,
            move |path, bytes| route.matches(path, bytes),
            load,
        );
    }
    if let Some(resources) = resources {
        registry.set_resource_registry(Arc::new(resources));
    }
    Ok(())
}

fn register_test_runners(
    registry: &ket_lang::LanguageRegistry,
    lock: &Lock,
    offline: bool,
    contract: Option<&(std::sync::Arc<Contract>, Operation)>,
) -> Result<()> {
    use ket_lang::test_runner::{ExternalTestRunnerPlugin, TEST_RUNNER_CAPABILITY};
    use std::sync::Arc;
    for (id, req) in &lock.packages {
        let p = &req.release.package;
        if !p.capabilities.contains(TEST_RUNNER_CAPABILITY) {
            continue;
        }
        let op = contract.map_or(Operation::Verify, |(_, op)| *op);
        if matches!(op, Operation::Project | Operation::Decode | Operation::View) {
            continue;
        }
        if let Some((c, _)) = contract {
            let d = &c.manifest[id];
            if !d
                .operations
                .get(&op)
                .is_some_and(|caps| caps.contains(TEST_RUNNER_CAPABILITY))
            {
                continue;
            }
        }
        if p.protocol != ket_lang::plugin::V2 {
            return Err(format!("Test runner plugin {id} requires ket.plugin/v2"));
        }
        let manager = Manager::open()?;
        if let Some((c, _)) = contract {
            c.acquire_id(&p.id, op, offline)?;
            manager.check_publisher(&req.source, &c.manifest[&p.id].publisher)?;
        } else {
            let mut one = Lock::default();
            one.add(req.clone());
            manager.resolve(&one, offline)?;
        }
        let pin = ExternalLanguagePluginPin {
            id: p.id.clone(),
            extensions: p.extensions.clone(),
            expected_sha512: p.artifact()?.sha512.clone(),
            entry_path: manager.validate(req)?.display().to_string(),
        };
        let adapter = ket_lang::ExternalPluginAdapter::new_resource(
            pin,
            ket_lang::SandboxPolicy::default(),
        )?;
        let plugin = ExternalTestRunnerPlugin::new(Arc::new(adapter))?;
        registry.register_test_runner_plugin(Arc::new(plugin));
    }
    Ok(())
}

fn register_packages(
    registry: &mut ket_lang::LanguageRegistry,
    lock: &Lock,
    offline: bool,
    contract: Option<&(std::sync::Arc<Contract>, Operation)>,
) -> Result<()> {
    register_resources(registry, lock, offline, contract)?;
    register_test_runners(registry, lock, offline, contract)?;
    for (id, req) in &lock.packages {
        let p = &req.release.package;
        if id != &p.id {
            return Err("Invalid package identity".into());
        }
        if !p.capabilities.contains("language") {
            continue;
        }
        let mut one = Lock::default();
        one.add(req.clone());
        if !p.media_types.is_empty() || !p.signatures.is_empty() {
            let hints = p.clone();
            registry.register_matcher(id, move |path, bytes| hints.matches(path, bytes));
        }
        let protocol = p.protocol.clone();
        let pkg_digest = ket_lang::sha512_hex(
            &serde_json::to_vec(&req.release).map_err(|e| e.to_string())?,
        );
        registry.set_package_fingerprint(id, format!("pkg-v1:{protocol}:{pkg_digest}"));
        if let Some((contract, op)) = contract {
            let c = std::sync::Arc::clone(contract);
            let name = id.clone();
            let operation = *op;
            registry.guard_package(id, move || c.acquire_id(&name, operation, true));
        }
        let binding = contract.cloned().map(|(c, op)| (c, op, id.clone()));
        registry.register_package(id, &p.extensions, move || {
            let manager = Manager::open()?;
            if let Some((contract, op, id)) = &binding {
                contract.acquire_id(id, *op, offline)?;
            }
            let pin = manager
                .resolve(&one, offline)
                .map_err(|e| {
                    format!(
                        "Language operation requires {}: {e}",
                        one.packages.keys().next().unwrap()
                    )
                })?
                .pop()
                .ok_or("Missing language pin")?;
            let adapter =
                ket_lang::ExternalPluginAdapter::new(pin, ket_lang::SandboxPolicy::default())?;
            let caps = adapter.capabilities()?;
            if (ket_lang::official::matches_package(&caps.id, &caps.extensions)
                && caps.source_model.as_deref() != Some("ket.source/v1"))
                || caps.protocol != protocol
                || caps.id != adapter.pin().id
                || adapter
                    .pin()
                    .extensions
                    .iter()
                    .any(|e| !caps.extensions.contains(e))
            {
                return Err("Plugin protocol did not match signed package".into());
            }
            Ok(adapter)
        })?;
    }
    Ok(())
}

pub(crate) fn register(
    registry: &mut ket_lang::LanguageRegistry,
    root: &Path,
    pins: &[ExternalLanguagePluginPin],
    force_offline: bool,
) -> Result<()> {
    if pins.is_empty() {
        return Ok(());
    }
    let mut lock = Lock::read(root)?;
    let manager = Manager::open()?;
    for pin in pins {
        if Path::new(&pin.entry_path).starts_with(&manager.home) {
            let req = lock
                .packages
                .get(&pin.id)
                .ok_or("Missing signed plugin requirement")?;
            let artifact = req.release.package.artifact()?;
            if req.release.package.extensions != pin.extensions
                || !req.release.package.capabilities.contains("language")
                || manager
                    .home
                    .join(&pin.id)
                    .join(&pin.expected_sha512)
                    .join(&artifact.file)
                    != Path::new(&pin.entry_path)
                || req.release.package.artifact()?.sha512 != pin.expected_sha512
            {
                return Err("Plugin lock does not match authenticated pin".into());
            }
        } else {
            registry.register_external_plugin(
                pin.clone(),
                ket_lang::SandboxPolicy::default()
                    .with_unsafe_allow_unsandboxed(ket_lang::unsafe_unsandboxed_env_enabled()),
            )?;
        }
    }
    lock.packages.retain(|id, _| {
        pins.iter()
            .any(|p| &p.id == id && Path::new(&p.entry_path).starts_with(&manager.home))
    });
    register_lock(registry, &lock, force_offline || offline())
}
