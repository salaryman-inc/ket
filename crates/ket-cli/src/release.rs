//! CLI commands for RFC 8554 / NIST SP 800-208 LMS/HSS release signing, verification,
//! trust-root pinning, capacity status, rotation, and revocation.

use clap::Subcommand;
use ket_crypto::{
    generate_release_key_id, persistence::write_private, schema,
    verify_lms_release_against_pinned_roots, verify_lms_release_attestation, HssParams,
    LmsHashAlgorithm, LmsReleaseAttestation, LmsReleaseKeyPair, LmsReleasePublicKey,
    ReleaseManifest, ReleaseRotationPayload, ReleaseTrustRootStatus, DEFAULT_LOW_LEAF_PERCENT,
    DEFAULT_LOW_LEAF_THRESHOLD,
};
use ket_daemon::{
    load_pinned_release_trust_roots, write_atomic, KetWorkspaceServer, McpProfile,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Subcommand)]
pub(crate) enum ReleaseAction {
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
        #[arg(long)]
        warn_threshold: Option<u64>,
        #[arg(long)]
        warn_percent: Option<u8>,
    },
    /// Verify a signed RFC 8554 LMS/HSS release attestation completely offline
    Verify {
        attestation: PathBuf,
        /// Explicit offline public key JSON file (overrides pinned .ket/config.json trust roots)
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Workspace root containing pinned release trust roots in .ket/config.json
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Rotate to a fresh HSS release keypair, optionally attesting with the old key and archiving the old root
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
        /// Skip signing a rotation attestation with the previous key (e.g., if exhausted or compromised)
        #[arg(long)]
        no_attest: bool,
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

            println!("Pinned release trust roots ({}):", ws.release_trust_roots.len());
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
        ReleaseAction::Sign {
            src_dir,
            tag,
            out,
            pubkey_out,
            key_file,
            warn_threshold,
            warn_percent,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let (att, state_path, remaining, total, warning) = ws.with_snapshot(|ws| {
                let state_path = match key_file {
                    Some(path) => path,
                    None => ws.release_key_path()?,
                };
                let mut lms = LmsReleaseKeyPair::load_or_create(&state_path, "ket-release-key")?;
                let manifest = ReleaseManifest {
                    release_tag: tag.clone(),
                    frontier_id: ws.repo.frontier_id(),
                    graph_sha512: ws.graph_sha512(),
                    log_tip_sha512: ws.log.tip_hash(),
                    issued_at_unix: unix_now(),
                };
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
            repo,
        } => {
            let att: LmsReleaseAttestation = serde_json::from_str(
                &fs::read_to_string(&attestation).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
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
            no_attest,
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

            let new_kp = LmsReleaseKeyPair::generate_with_params(id, params)?;

            let mut archived_backup_path: Option<PathBuf> = None;
            let rotation_att = if old_key_path.try_exists().map_err(|e| e.to_string())? {
                let mut old_kp = LmsReleaseKeyPair::load(&old_key_path)?;
                let att = if !no_attest && !old_kp.is_exhausted() {
                    let payload = ReleaseRotationPayload {
                        previous_key_id: old_kp.public.key_id.clone(),
                        previous_hss_public_key_hex: old_kp.public.hss_public_key_hex.clone(),
                        new_key_id: new_kp.public.key_id.clone(),
                        new_hss_public_key_hex: new_kp.public.hss_public_key_hex.clone(),
                        rotated_at_unix: now,
                    };
                    Some(old_kp.sign_rotation_persisted(&old_key_path, payload)?)
                } else {
                    None
                };
                if old_key_path == new_key_path {
                    let backup = archive_key_backup_path(&old_key_path, &old_kp.public.key_id);
                    let raw_old = fs::read(&old_key_path).map_err(|e| e.to_string())?;
                    write_private(&backup, &raw_old, true)?;
                    archived_backup_path = Some(backup);
                }
                att
            } else {
                None
            };

            let replace_dest = old_key_path == new_key_path
                && new_key_path.try_exists().map_err(|e| e.to_string())?;
            if !replace_dest && new_key_path.try_exists().map_err(|e| e.to_string())? {
                return Err(format!(
                    "Destination release key already exists at {}. Choose a fresh --key-file or rotate in place.",
                    new_key_path.display()
                ));
            }
            write_private(
                &new_key_path,
                schema::encode(&new_kp)?.as_bytes(),
                replace_dest,
            )?;

            ws.rotate_release_trust_root(&new_kp.public, now, rotation_att.clone())?;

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
