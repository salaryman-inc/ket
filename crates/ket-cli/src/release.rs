//! CLI commands for RFC 8554 / NIST SP 800-208 LMS/HSS release signing, verification,
//! trust-root pinning, capacity status, rotation, and revocation.

use clap::Subcommand;
use ket_crypto::{
    generate_release_key_id, persistence::write_private, schema,
    verify_lms_release_against_pinned_roots, verify_lms_release_attestation, HssParams,
    LmsHashAlgorithm, LmsReleaseAttestation, LmsReleaseKeyPair, LmsReleasePublicKey,
    ReleaseRootRecoveryAuthorization, ReleaseRotationPayload, ReleaseTrustRoot,
    ReleaseTrustRootStatus, DEFAULT_LOW_LEAF_PERCENT, DEFAULT_LOW_LEAF_THRESHOLD,
};
use ket_daemon::{
    load_pinned_release_trust_roots, write_atomic, KetWorkspaceServer, McpProfile,
};
use serde_json::json;
use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub(crate) struct Create {
    label: String,
    #[arg(long, conflicts_with = "frontier")]
    track: Option<String>,
    #[arg(long)]
    frontier: Option<String>,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    notes: Option<String>,
    /// JSON object with string keys and values
    #[arg(long)]
    metadata: Option<String>,
    #[arg(long)]
    sha512sums: Option<PathBuf>,
    #[command(flatten)]
    signing: Signing,
}

#[derive(clap::Args)]
pub(crate) struct Signing {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long, conflicts_with = "external_pubkey")]
    key_file: Option<PathBuf>,
    /// Pinned public key JSON for `KET_RELEASE_SIGNING_ENDPOINT`
    #[arg(long)]
    external_pubkey: Option<PathBuf>,
    #[arg(long)]
    allow_ephemeral_dryrun: bool,
}

type Signer = Box<dyn FnOnce(ket_crypto::ReleaseManifest) -> Result<LmsReleaseAttestation, String>>;

impl Signing {
    fn open(self) -> Result<(KetWorkspaceServer, LmsReleasePublicKey, Signer), String> {
        let ws = KetWorkspaceServer::new(&self.repo, None, McpProfile::Full)?;
        if let Some(path) = self.external_pubkey {
            let public: LmsReleasePublicKey =
                serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            return Ok((ws, public, Box::new(|m| external_sign(&m))));
        }
        let path = match self.key_file {
            Some(p) => p,
            None => ws.release_key_path()?,
        };
        guard_ephemeral_ci_state_path(&path, self.allow_ephemeral_dryrun)?;
        let mut key = LmsReleaseKeyPair::load(&path)?;
        Ok((
            ws,
            key.public.clone(),
            Box::new(move |m| key.sign_release_persisted(&path, m)),
        ))
    }
}

fn external_sign(m: &ket_crypto::ReleaseManifest) -> Result<LmsReleaseAttestation, String> {
    let endpoint = std::env::var("KET_RELEASE_SIGNING_ENDPOINT")
        .map_err(|_| "Set KET_RELEASE_SIGNING_ENDPOINT")?;
    if !endpoint.starts_with("https://") {
        return Err("Signing endpoint must use HTTPS".into());
    }
    let token =
        std::env::var("KET_RELEASE_SIGNING_TOKEN").map_err(|_| "Set KET_RELEASE_SIGNING_TOKEN")?;
    let id = ket_lang::sha512_hex(&ket_crypto::canonical_release_manifest_bytes(m)?);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    agent
        .post(format!(
            "{}/v1/release/sign",
            endpoint.trim_end_matches('/')
        ))
        .header("Authorization", format!("Bearer {token}"))
        .header("Idempotency-Key", &id)
        .send_json(json!({
            "releaseTag": m.release_tag,
            "commitSha": m.graph_sha512,
            "idempotencyKey": id,
            "manifest": m
        }))
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_json()
        .map_err(|e| e.to_string())
}

fn verify_record(
    repo: &Path,
    label: &str,
    pubkey: Option<PathBuf>,
    roots: Option<PathBuf>,
    sums: Option<PathBuf>,
    expected: Option<String>,
) -> Result<(), String> {
    if pubkey.is_some() && roots.is_some() {
        return Err("Choose either --pubkey or --trust-roots".into());
    }
    let ws = KetWorkspaceServer::new(repo, None, McpProfile::Full)?;
    let r = ws.releases().get(label).ok_or("Unknown release")?;
    if expected.is_some_and(|s| s != label) {
        return Err("Release label mismatch".into());
    }
    ws.release_graph(&format!("release:{label}"))?;
    let roots = if let Some(path) = roots {
        load_external_trust_roots(&path)?
    } else if let Some(path) = pubkey {
        let pk = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        vec![ReleaseTrustRoot::active_from_public(&pk, 0, None)?]
    } else {
        ws.release_trust_roots.clone()
    };
    let mut status = r.summary(&roots);
    status["signatureValid"] = json!(true);
    let artifact = if let Some(path) = sums {
        if r.proof.attestation.manifest.sha512_sums_sha512.as_deref()
            != Some(&file_sha512_hex(&path)?)
        {
            return Err("SHA512SUMS checksum mismatch".into());
        }
        "verified"
    } else {
        "unchecked"
    };
    status["artifactVerification"] = json!(artifact);
    println!("{status}");
    verify_lms_release_against_pinned_roots(&roots, &r.proof.attestation)?;
    if let Some(w) = &r.withdrawal {
        verify_lms_release_against_pinned_roots(&roots, &w.proof.attestation)?;
    }
    Ok(())
}

#[derive(Subcommand)]
pub(crate) enum ReleaseAction {
    /// Sign and register an immutable Track or numbered Frontier
    Create(Box<Create>),
    /// Pin a release public key obtained independently from the signing service
    Pin {
        pubkey: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// List registered labels, trust and withdrawal status
    List {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Inspect the full signed record and any withdrawal
    Show {
        label: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Sign an irreversible withdrawal while retaining the record
    Withdraw {
        label: String,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        signing: Signing,
    },
    /// Generate a standards-compliant RFC 8554 / SP 800-208 LMS/HSS release keypair
    Keygen {
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
        /// Number of HSS tree levels (1, 2, or 3)
        #[arg(long)]
        levels: Option<usize>,
        /// Comma-separated Merkle tree heights per level (each in 5,10,15,20,25), e.g. 10,10
        #[arg(long)]
        heights: Option<String>,
        /// LM-OTS Winternitz parameter (w1, w2, w4, w8)
        #[arg(long, default_value = "w4")]
        lmots: String,
        /// Hash family (sha256, sha256-192, shake256, shake256-192)
        #[arg(long, default_value = "sha256")]
        hash: String,
        /// Path to store the stateful private release key outside the workspace
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional path to write the public key JSON file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Pin the generated HSS public key as an active release trust root in .ket/config.json
        #[arg(long)]
        pin: bool,
        /// Overwrite an existing key file at --key-file
        #[arg(long)]
        force: bool,
    },
    /// Show pinned release trust roots, parameter sets, remaining leaves, and low-leaf warnings
    Status {
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_LOW_LEAF_THRESHOLD)]
        warn_threshold: u64,
        #[arg(long, default_value_t = DEFAULT_LOW_LEAF_PERCENT)]
        warn_percent: u8,
        #[arg(long)]
        json: bool,
    },
    /// Build a canonical unsigned release manifest JSON for external durable HSM/KMS signing
    Manifest {
        src_dir: PathBuf,
        #[arg(long)]
        tag: String,
        /// Optional SHA512SUMS file whose SHA-512 digest will be bound into the manifest
        #[arg(long)]
        sha512sums: Option<PathBuf>,
        /// Optional output JSON file (writes to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign a frozen Frontier snapshot using atomic leaf reservation on a stateful LMS/HSS keypair
    Sign {
        src_dir: PathBuf,
        #[arg(long)]
        tag: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional SHA512SUMS file whose SHA-512 digest will be cryptographically bound into the attestation
        #[arg(long)]
        sha512sums: Option<PathBuf>,
        /// Explicitly initialize a new stateful keypair if the key file does not yet exist
        #[arg(long)]
        init: bool,
        /// Explicitly permit signing inside an ephemeral CI temp directory for throwaway dry-runs only
        #[arg(long)]
        allow_ephemeral_dryrun: bool,
        #[arg(long)]
        warn_threshold: Option<u64>,
        #[arg(long)]
        warn_percent: Option<u8>,
    },
    /// Verify a signed RFC 8554 LMS/HSS release attestation completely offline
    Verify {
        attestation: PathBuf,
        /// Explicit out-of-band public key JSON file
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Explicit out-of-band pinned trust-roots JSON file (array of `ReleaseTrustRoot` or config object)
        #[arg(long)]
        trust_roots: Option<PathBuf>,
        /// Workspace root containing .ket/config.json (requires --allow-repo-trust-roots)
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Explicitly opt in to loading trust roots from <repo>/.ket/config.json (self-referential)
        #[arg(long)]
        allow_repo_trust_roots: bool,
        /// Optional SHA512SUMS file to verify against manifest.sha512SumsSha512
        #[arg(long)]
        sha512sums: Option<PathBuf>,
        /// Optional expected release tag to verify against manifest.releaseTag
        #[arg(long)]
        expected_tag: Option<String>,
    },
    /// Rotate to a fresh HSS release keypair chained from the pinned active root (or dual-signed recovery)
    Rotate {
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        levels: Option<usize>,
        #[arg(long)]
        heights: Option<String>,
        #[arg(long, default_value = "w4")]
        lmots: String,
        #[arg(long, default_value = "sha256")]
        hash: String,
        /// Destination path for the new stateful private release key
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Path to the previous stateful release key (defaults to --key-file)
        #[arg(long)]
        old_key_file: Option<PathBuf>,
        /// Optional path to write the new public key JSON file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional path to write the signed rotation attestation JSON file
        #[arg(long)]
        attestation_out: Option<PathBuf>,
        /// Dual-signed capability-authorized recovery JSON (approver != author) for exhausted/compromised roots
        #[arg(long)]
        recovery_auth: Option<PathBuf>,
    },
    /// Revoke a pinned release trust root in .ket/config.json so verification fails closed
    Revoke {
        key_id: String,
        #[arg(default_value = ".")]
        src_dir: PathBuf,
    },
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn file_sha512_hex(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("Read SHA512SUMS {}: {e}", path.display()))?;
    let mut hasher = Sha512::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn path_is_within(candidate: &Path, dir: &Path) -> bool {
    let resolved_candidate = fs::canonicalize(candidate).unwrap_or_else(|_| {
        candidate
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .map_or_else(
                || candidate.to_path_buf(),
                |p| {
                    candidate
                        .file_name()
                        .map_or_else(|| p.clone(), |name| p.join(name))
                },
            )
    });
    let resolved_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    resolved_candidate.starts_with(&resolved_dir)
}

fn guard_ephemeral_ci_state_path(
    state_path: &Path,
    allow_ephemeral_dryrun: bool,
) -> Result<(), String> {
    if allow_ephemeral_dryrun {
        return Ok(());
    }
    let in_gha = std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| !v.is_empty());
    let forbid_ephemeral =
        std::env::var_os("KET_FORBID_EPHEMERAL_STATE").is_some_and(|v| v == "1");
    if !in_gha && !forbid_ephemeral {
        return Ok(());
    }
    let mut ephemeral_roots = vec![std::env::temp_dir()];
    for var in ["RUNNER_TEMP", "TMPDIR", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(var) {
            if !val.is_empty() {
                ephemeral_roots.push(PathBuf::from(val));
            }
        }
    }
    if ephemeral_roots
        .iter()
        .any(|root| path_is_within(state_path, root))
    {
        return Err(format!(
            "Refusing to sign with stateful LMS/HSS key inside ephemeral CI temp path '{}'. Discarding updated LMS/HSS state + .lock WAL journal causes catastrophic LM-OTS leaf reuse. Use a durable signing service (KET_RELEASE_SIGNING_ENDPOINT) or persistent signing host; pass --allow-ephemeral-dryrun only for throwaway dry-run smoke tests.",
            state_path.display()
        ));
    }
    Ok(())
}

fn load_external_trust_roots(path: &Path) -> Result<Vec<ReleaseTrustRoot>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Read trust roots {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid trust roots JSON {}: {e}", path.display()))?;
    if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| format!("Invalid ReleaseTrustRoot array in {}: {e}", path.display()))
    } else if let Some(roots_val) = val.get("releaseTrustRoots") {
        serde_json::from_value(roots_val.clone()).map_err(|e| {
            format!(
                "Invalid releaseTrustRoots field in {}: {e}",
                path.display()
            )
        })
    } else {
        Err(format!(
            "Trust roots file {} must be a JSON array of ReleaseTrustRoot or an object with a releaseTrustRoots array",
            path.display()
        ))
    }
}

fn parse_winternitz(spec: &str) -> Result<u8, String> {
    let cleaned = spec.trim().to_ascii_lowercase();
    let stripped = cleaned.strip_prefix('w').unwrap_or(&cleaned);
    let w: u8 = stripped
        .parse()
        .map_err(|_| format!("Invalid --lmots value '{spec}'. Expected w1, w2, w4, or w8"))?;
    if matches!(w, 1 | 2 | 4 | 8) {
        Ok(w)
    } else {
        Err(format!(
            "Unsupported Winternitz parameter w={w}. Expected w1, w2, w4, or w8"
        ))
    }
}

fn parse_hss_params(
    hash_str: &str,
    lmots_str: &str,
    levels: Option<usize>,
    heights: Option<&str>,
) -> Result<HssParams, String> {
    let hash = LmsHashAlgorithm::parse_cli(hash_str)?;
    let w = parse_winternitz(lmots_str)?;

    let parsed_heights: Vec<u8> = if let Some(raw) = heights {
        let mut hs = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let h: u8 = trimmed.parse().map_err(|_| {
                format!("Invalid tree height '{trimmed}' in --heights. Expected 5, 10, 15, 20, or 25")
            })?;
            hs.push(h);
        }
        if hs.is_empty() {
            return Err("--heights must specify at least one tree height".to_string());
        }
        if let Some(expected_levels) = levels {
            if hs.len() != expected_levels {
                return Err(format!(
                    "--levels {expected_levels} does not match --heights count ({})",
                    hs.len()
                ));
            }
        }
        hs
    } else {
        match levels.unwrap_or(2) {
            1 => vec![10],
            2 => vec![10, 10],
            3 => vec![10, 10, 5],
            other => {
                return Err(format!(
                    "Unsupported --levels {other}. Expected 1, 2, or 3"
                ));
            }
        }
    };

    HssParams::from_spec(hash, &parsed_heights, w)
}

fn archive_key_backup_path(original: &Path, old_key_id: &str) -> PathBuf {
    let sanitized: String = old_key_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let parent = original
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = original
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("lms-release-key");
    parent.join(format!("{stem}.archived.{sanitized}.json"))
}

const fn status_label(status: ReleaseTrustRootStatus) -> &'static str {
    match status {
        ReleaseTrustRootStatus::Active => "active",
        ReleaseTrustRootStatus::Archived => "archived",
        ReleaseTrustRootStatus::Revoked => "revoked",
    }
}

pub(crate) fn run(action: ReleaseAction) -> Result<(), String> {
    match action {
        ReleaseAction::Pin { pubkey, repo } => {
            let mut ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)?;
            let actor = ws.local_signer()?;
            if !ws
                .effective_actor_policy(&actor.actor_id)
                .is_some_and(|p| p.can_manage_policy)
            {
                return Err("Pinning requires repository policy authority".into());
            }
            let pk = serde_json::from_slice(&fs::read(pubkey).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            println!("{}", json!(ws.pin_release_trust_root(&pk, unix_now())?));
            Ok(())
        }
        ReleaseAction::Create(args) => {
            let Create {
                label,
                track,
                frontier,
                title,
                notes,
                metadata,
                sha512sums,
                signing,
            } = *args;
            let (mut ws, public, sign) = signing.open()?;
            let source = track
                .map(|t| format!("track:{t}"))
                .or(frontier)
                .unwrap_or_else(|| ws.repo.frontier_id());
            let details = ket_daemon::releases::Details {
                title,
                notes,
                metadata: metadata
                    .map(|s| serde_json::from_str(&s))
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .unwrap_or_default(),
            };
            let record = ws.create_release(
                &label,
                &source,
                details,
                sha512sums.as_deref().map(file_sha512_hex).transpose()?,
                &public,
                sign,
            )?;
            println!("{}", record.summary(&ws.release_trust_roots));
            Ok(())
        }
        ReleaseAction::Withdraw {
            label,
            reason,
            signing,
        } => {
            let (mut ws, public, sign) = signing.open()?;
            let record = ws.withdraw_release(&label, &reason, &public, sign)?;
            println!("{}", record.summary(&ws.release_trust_roots));
            Ok(())
        }
        ReleaseAction::List { repo } => {
            let ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)?;
            println!(
                "{}",
                json!(ws
                    .releases()
                    .values()
                    .map(|r| r.summary(&ws.release_trust_roots))
                    .collect::<Vec<_>>())
            );
            Ok(())
        }
        ReleaseAction::Show { label, repo } => {
            let ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)?;
            let r = ws.releases().get(&label).ok_or("Unknown release")?;
            println!("{}", r.inspect(&ws.release_trust_roots));
            Ok(())
        }
        ReleaseAction::Keygen {
            src_dir,
            key_id,
            levels,
            heights,
            lmots,
            hash,
            key_file,
            out,
            pin,
            force,
        } => {
            let params = parse_hss_params(&hash, &lmots, levels, heights.as_deref())?;
            let id = match key_id {
                Some(id) => id,
                None => generate_release_key_id()?,
            };
            let need_ws = key_file.is_none() || pin;
            let mut ws_opt = if need_ws {
                Some(KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?)
            } else {
                None
            };
            let state_path = match key_file {
                Some(path) => path,
                None => ws_opt
                    .as_ref()
                    .ok_or("Missing workspace")?
                    .release_key_path()?,
            };
            let kp = LmsReleaseKeyPair::create_persisted(&state_path, id, params, force)?;
            if let Some(ref pub_out) = out {
                write_atomic(
                    pub_out,
                    &serde_json::to_vec_pretty(&kp.public).map_err(|e| e.to_string())?,
                )?;
            }
            if pin {
                let ws = ws_opt.as_mut().ok_or("Missing workspace")?;
                ws.pin_release_trust_root(&kp.public, unix_now())?;
            }
            println!("Generated RFC 8554 LMS/HSS release keypair:");
            println!("  keyId:          {}", kp.public.key_id);
            println!("  algorithm:      {}", kp.public.algorithm);
            println!("  totalCapacity:  {} leaves", kp.total_capacity());
            println!("  hssPublicKey:   {}", kp.public.hss_public_key_hex);
            println!("  stateFile:      {}", state_path.display());
            if let Some(pub_out) = out {
                println!("  publicKeyOut:   {}", pub_out.display());
            }
            if pin {
                println!("  pinnedInConfig: yes (status=active)");
            }
            Ok(())
        }
        ReleaseAction::Status {
            src_dir,
            key_file,
            warn_threshold,
            warn_percent,
            json: as_json,
        } => {
            let ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let state_path = match key_file {
                Some(path) => path,
                None => ws.release_key_path()?,
            };
            let local_kp = if state_path.try_exists().map_err(|e| e.to_string())? {
                Some(LmsReleaseKeyPair::load(&state_path)?)
            } else {
                None
            };
            let mut warnings = Vec::new();
            if let Some(ref kp) = local_kp {
                if let Some(warn) = kp.low_leaf_warning(Some(warn_threshold), Some(warn_percent)) {
                    warnings.push(warn);
                }
            }
            if as_json {
                let payload = json!({
                    "trustRoots": ws.release_trust_roots,
                    "localKey": local_kp.as_ref().map(|kp| json!({
                        "keyId": kp.public.key_id,
                        "algorithm": kp.public.algorithm,
                        "levels": kp.public.levels,
                        "heights": kp.public.heights,
                        "totalCapacity": kp.total_capacity(),
                        "usedLeaves": kp.used_leaves(),
                        "remainingLeaves": kp.remaining_leaves(),
                        "exhausted": kp.is_exhausted(),
                        "hssPublicKeyHex": kp.public.hss_public_key_hex,
                        "rootHex": kp.public.root_hex,
                        "statePath": state_path.display().to_string(),
                    })),
                    "warnings": warnings,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            println!(
                "Pinned release trust roots ({}):",
                ws.release_trust_roots.len()
            );
            if ws.release_trust_roots.is_empty() {
                println!("  (none pinned in .ket/config.json; run `ket release keygen --pin`)");
            } else {
                for root in &ws.release_trust_roots {
                    let short_root = &root.root_hex[..16.min(root.root_hex.len())];
                    println!(
                        "  - {} [{}] {} (capacity={}, root={}...)",
                        root.key_id,
                        status_label(root.status),
                        root.algorithm,
                        root.total_capacity,
                        short_root
                    );
                }
            }
            if let Some(kp) = local_kp {
                println!("Local release signing key ({}):", state_path.display());
                println!("  keyId:           {}", kp.public.key_id);
                println!("  algorithm:       {}", kp.public.algorithm);
                println!("  totalCapacity:   {}", kp.total_capacity());
                println!("  usedLeaves:      {}", kp.used_leaves());
                println!("  remainingLeaves: {}", kp.remaining_leaves());
                for w in &warnings {
                    println!("  {w}");
                }
            } else {
                println!(
                    "Local release signing key: none at {} (run `ket release keygen --pin`)",
                    state_path.display()
                );
            }
            Ok(())
        }
        ReleaseAction::Manifest {
            src_dir,
            tag,
            sha512sums,
            out,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let sums_digest = match sha512sums {
                Some(ref path) => Some(file_sha512_hex(path)?),
                None => None,
            };
            let manifest = ws.with_snapshot(|ws| Ok(ws.release_manifest(&tag, sums_digest)))?;
            let encoded = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                write_atomic(&out_path, encoded.as_bytes())?;
            } else {
                println!("{encoded}");
            }
            Ok(())
        }
        ReleaseAction::Sign {
            src_dir,
            tag,
            out,
            pubkey_out,
            key_file,
            sha512sums,
            init,
            allow_ephemeral_dryrun,
            warn_threshold,
            warn_percent,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let sums_digest = match sha512sums {
                Some(ref path) => Some(file_sha512_hex(path)?),
                None => None,
            };
            let (att, state_path, remaining, total, warning) = ws.with_snapshot(|ws| {
                let state_path = match key_file {
                    Some(path) => path,
                    None => ws.release_key_path()?,
                };
                guard_ephemeral_ci_state_path(&state_path, allow_ephemeral_dryrun)?;
                let mut lms = if state_path.try_exists().map_err(|e| e.to_string())? {
                    LmsReleaseKeyPair::load(&state_path)?
                } else if init {
                    LmsReleaseKeyPair::load_or_create(&state_path, "ket-release-key")?
                } else {
                    return Err(format!(
                        "Release signing key does not exist at {}. Run `ket release keygen --pin` first (or pass --init to create a keypair explicitly).",
                        state_path.display()
                    ));
                };
                ws.check_frontier_release()?;
                let manifest = ws.release_manifest(&tag, sums_digest);
                let att = lms.sign_release_persisted(&state_path, manifest)?;
                write_atomic(
                    &out,
                    &serde_json::to_vec_pretty(&att).map_err(|e| e.to_string())?,
                )?;
                if let Some(ref pk_out) = pubkey_out {
                    write_atomic(
                        pk_out,
                        &serde_json::to_vec_pretty(&lms.public).map_err(|e| e.to_string())?,
                    )?;
                }
                let warn = lms.low_leaf_warning(warn_threshold, warn_percent);
                Ok((
                    att,
                    state_path,
                    lms.remaining_leaves(),
                    lms.total_capacity(),
                    warn,
                ))
            })?;
            println!(
                "Signed release {tag} @ {} with {} (keyId={}, leaf #{}, remaining={}/{}, state persisted to {})",
                att.manifest.frontier_id,
                att.algorithm,
                att.key_id,
                att.leaf_index,
                remaining,
                total,
                state_path.display()
            );
            if let Some(w) = warning {
                eprintln!("{w}");
            }
            Ok(())
        }
        ReleaseAction::Verify {
            attestation,
            pubkey,
            trust_roots,
            repo,
            allow_repo_trust_roots,
            sha512sums,
            expected_tag,
        } => {
            let name = attestation.to_string_lossy();
            if name.starts_with("release:")
                || !attestation.try_exists().map_err(|e| e.to_string())?
            {
                return verify_record(
                    &repo,
                    name.strip_prefix("release:").unwrap_or(&name),
                    pubkey,
                    trust_roots,
                    sha512sums,
                    expected_tag,
                );
            }
            let att: LmsReleaseAttestation = serde_json::from_str(
                &fs::read_to_string(&attestation).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            if let Some(ref expected) = expected_tag {
                if att.manifest.release_tag != *expected {
                    return Err(format!(
                        "Release attestation tag mismatch: expected '{expected}', got '{}'",
                        att.manifest.release_tag
                    ));
                }
            }
            if let Some(ref sums_path) = sha512sums {
                let actual_sums = file_sha512_hex(sums_path)?;
                let Some(ref attested_sums) = att.manifest.sha512_sums_sha512 else {
                    return Err(
                        "Release attestation does not bind sha512SumsSha512; refusing unauthenticated SHA512SUMS"
                            .to_string(),
                    );
                };
                if !ct_str_eq(&attested_sums.to_ascii_lowercase(), &actual_sums) {
                    return Err(format!(
                        "SHA512SUMS digest mismatch against attestation (expected {attested_sums}, got {actual_sums})"
                    ));
                }
            }
            if let Some(pubkey_path) = pubkey {
                let pk: LmsReleasePublicKey = serde_json::from_str(
                    &fs::read_to_string(&pubkey_path).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if verify_lms_release_attestation(&pk, &att) {
                    let short_root = &pk.root_hex[..16.min(pk.root_hex.len())];
                    println!(
                        "VERIFIED OK: release {} @ {} (explicit pubkey {}, LMS root={}..., leaf #{})",
                        att.manifest.release_tag,
                        att.manifest.frontier_id,
                        pk.key_id,
                        short_root,
                        att.leaf_index
                    );
                    return Ok(());
                }
                return Err("LMS/HSS release attestation verification FAILED".to_string());
            }

            if let Some(trust_roots_path) = trust_roots {
                let pinned = load_external_trust_roots(&trust_roots_path)?;
                if pinned.is_empty() {
                    return Err(format!(
                        "No release trust roots found in {}",
                        trust_roots_path.display()
                    ));
                }
                let matched = verify_lms_release_against_pinned_roots(&pinned, &att)?;
                let short_root = &matched.root_hex[..16.min(matched.root_hex.len())];
                println!(
                    "VERIFIED OK: release {} @ {} (external trust root {} [{}], LMS root={}..., leaf #{})",
                    att.manifest.release_tag,
                    att.manifest.frontier_id,
                    matched.key_id,
                    status_label(matched.status),
                    short_root,
                    att.leaf_index
                );
                return Ok(());
            }

            if !allow_repo_trust_roots {
                return Err(format!(
                    "Refusing self-referential trust-root lookup from {}/.ket/config.json. Pass an out-of-band --pubkey <file> or --trust-roots <file>, or pass --allow-repo-trust-roots to explicitly trust the repository's own .ket/config.json.",
                    repo.display()
                ));
            }

            eprintln!(
                "WARNING: verifying against repository-local {}/.ket/config.json trust roots (--allow-repo-trust-roots); prefer out-of-band --pubkey or --trust-roots.",
                repo.display()
            );
            let pinned = load_pinned_release_trust_roots(&repo)?;
            if pinned.is_empty() {
                return Err(format!(
                    "No pinned release trust roots found in {}/.ket/config.json. Pass --pubkey <file> or pin a root with `ket release keygen --pin`.",
                    repo.display()
                ));
            }
            let matched = verify_lms_release_against_pinned_roots(&pinned, &att)?;
            let short_root = &matched.root_hex[..16.min(matched.root_hex.len())];
            println!(
                "VERIFIED OK: release {} @ {} (pinned trust root {} [{}], LMS root={}..., leaf #{})",
                att.manifest.release_tag,
                att.manifest.frontier_id,
                matched.key_id,
                status_label(matched.status),
                short_root,
                att.leaf_index
            );
            Ok(())
        }
        ReleaseAction::Rotate {
            src_dir,
            key_id,
            levels,
            heights,
            lmots,
            hash,
            key_file,
            old_key_file,
            out,
            attestation_out,
            recovery_auth,
        } => {
            let params = parse_hss_params(&hash, &lmots, levels, heights.as_deref())?;
            let id = match key_id {
                Some(id) => id,
                None => generate_release_key_id()?,
            };
            let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let new_key_path = match key_file {
                Some(path) => path,
                None => ws.release_key_path()?,
            };
            let old_key_path = old_key_file.unwrap_or_else(|| new_key_path.clone());
            let now = unix_now();

            let has_active_root = ws
                .release_trust_roots
                .iter()
                .any(|r| r.status == ReleaseTrustRootStatus::Active);

            let replace_dest = old_key_path == new_key_path
                && new_key_path.try_exists().map_err(|e| e.to_string())?;
            if !replace_dest && new_key_path.try_exists().map_err(|e| e.to_string())? {
                return Err(format!(
                    "Destination release key already exists at {}. Choose a fresh --key-file or rotate in place.",
                    new_key_path.display()
                ));
            }

            let new_kp = LmsReleaseKeyPair::generate_with_params(id, params)?;

            let mut archived_backup_path: Option<PathBuf> = None;
            let mut old_key_backup_material: Option<(PathBuf, Vec<u8>)> = None;
            let rotation_att = if let Some(ref recovery_path) = recovery_auth {
                let raw = fs::read_to_string(recovery_path).map_err(|e| {
                    format!("Read recovery authorization {}: {e}", recovery_path.display())
                })?;
                let auth: ReleaseRootRecoveryAuthorization =
                    serde_json::from_str(&raw).map_err(|e| {
                        format!(
                            "Invalid recovery authorization JSON {}: {e}",
                            recovery_path.display()
                        )
                    })?;
                ws.recover_release_trust_root(&new_kp.public, &auth)?;
                if old_key_path == new_key_path
                    && old_key_path.try_exists().map_err(|e| e.to_string())?
                {
                    let old_kp = LmsReleaseKeyPair::load(&old_key_path)?;
                    let backup = archive_key_backup_path(&old_key_path, &old_kp.public.key_id);
                    let raw_old = fs::read(&old_key_path).map_err(|e| e.to_string())?;
                    old_key_backup_material = Some((backup, raw_old));
                }
                None
            } else {
                let att = if old_key_path.try_exists().map_err(|e| e.to_string())? {
                    let mut old_kp = LmsReleaseKeyPair::load(&old_key_path)?;
                    if old_kp.is_exhausted() {
                        return Err(format!(
                            "Previous release key '{}' is exhausted and cannot sign a rotation attestation; provide --recovery-auth with dual capability authorization (approver != author).",
                            old_kp.public.key_id
                        ));
                    }
                    let payload = ReleaseRotationPayload {
                        previous_key_id: old_kp.public.key_id.clone(),
                        previous_hss_public_key_hex: old_kp.public.hss_public_key_hex.clone(),
                        new_key_id: new_kp.public.key_id.clone(),
                        new_hss_public_key_hex: new_kp.public.hss_public_key_hex.clone(),
                        rotated_at_unix: now,
                    };
                    let att = old_kp.sign_rotation_persisted(&old_key_path, payload)?;
                    if old_key_path == new_key_path {
                        let backup =
                            archive_key_backup_path(&old_key_path, &old_kp.public.key_id);
                        let raw_old = fs::read(&old_key_path).map_err(|e| e.to_string())?;
                        old_key_backup_material = Some((backup, raw_old));
                    }
                    Some(att)
                } else if has_active_root {
                    return Err(format!(
                        "Active pinned release trust root exists in .ket/config.json, but previous key file {} was not found. Supply --old-key-file for the active root or --recovery-auth with dual capability authorization (approver != author).",
                        old_key_path.display()
                    ));
                } else {
                    None
                };
                ws.rotate_release_trust_root(&new_kp.public, now, att.clone())?;
                att
            };

            if let Some((backup, raw_old)) = old_key_backup_material {
                write_private(&backup, &raw_old, true)?;
                archived_backup_path = Some(backup);
            }

            write_private(
                &new_key_path,
                schema::encode(&new_kp)?.as_bytes(),
                replace_dest,
            )?;

            if let Some(ref pub_out) = out {
                write_atomic(
                    pub_out,
                    &serde_json::to_vec_pretty(&new_kp.public).map_err(|e| e.to_string())?,
                )?;
            }
            if let (Some(att_out), Some(att)) = (attestation_out.as_ref(), rotation_att.as_ref()) {
                write_atomic(
                    att_out,
                    &serde_json::to_vec_pretty(att).map_err(|e| e.to_string())?,
                )?;
            }

            println!("Rotated RFC 8554 LMS/HSS release keypair:");
            println!("  newKeyId:       {}", new_kp.public.key_id);
            println!("  algorithm:      {}", new_kp.public.algorithm);
            println!("  totalCapacity:  {} leaves", new_kp.total_capacity());
            println!("  hssPublicKey:   {}", new_kp.public.hss_public_key_hex);
            println!("  stateFile:      {}", new_key_path.display());
            if let Some(backup) = archived_backup_path {
                println!("  archivedKey:    {}", backup.display());
            }
            if let Some(att) = rotation_att {
                println!(
                    "  attestation:    signed by predecessor '{}' (leaf #{})",
                    att.payload.previous_key_id, att.leaf_index
                );
            }
            Ok(())
        }
        ReleaseAction::Revoke { key_id, src_dir } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let revoked = ws.revoke_release_trust_root(&key_id)?;
            println!(
                "Revoked release trust root '{}' in .ket/config.json (status={})",
                revoked.key_id,
                status_label(revoked.status)
            );
            Ok(())
        }
    }
}
