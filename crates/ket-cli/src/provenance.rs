//! CLI commands for exporting and verifying SLSA v1.0 / audit provenance bundles.

use clap::Subcommand;
use ket_crypto::{
    provenance::verify_with_runners, ActorKeyPair, KeyRegistry, LmsReleaseAttestation,
    ReleaseTrustRoot, ShortLivedCert, SlsaProvenanceBundle,
};
use ket_workspace::{
    load_pinned_release_trust_roots, remote, write_atomic, KetWorkspaceServer, McpProfile,
};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub(crate) enum ProvenanceAction {
    /// Export a SLSA v1.0 / audit provenance bundle from a local workspace or hosted ket-server URL
    Export {
        /// Local workspace directory (ignored when --remote is supplied)
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional hosted ket-server repo URL (e.g. `<http://127.0.0.1:4180/v1/repos/org/repo>`)
        #[arg(long)]
        remote: Option<String>,
        /// Optional bearer token for hosted ket-server provenance fetch
        #[arg(long)]
        token: Option<String>,
        /// Optional short-lived ML-DSA-87 cert JSON file for hosted provenance fetch
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional ML-DSA-87 subject private key JSON file for `X-Ket-Cert` proof-of-possession
        #[arg(long)]
        key: Option<PathBuf>,
        /// Optional delegation certificate chain JSON array file for sub-delegated certs
        #[arg(long)]
        cert_chain: Option<PathBuf>,
        /// Optional RFC 8554 LMS/HSS release attestation JSON file(s) to link into local exports
        #[arg(long = "release-attestation")]
        release_attestations: Vec<PathBuf>,
        /// Run local checks and sign their result as an author
        #[arg(long, conflicts_with = "remote")]
        self_attest: bool,
        /// Optional repository URI label for local exports
        #[arg(long)]
        repo_uri: Option<String>,
        /// Optional output JSON file (writes to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a SLSA v1.0 / audit provenance bundle offline against workspace keys and release trust roots
    Verify {
        bundle: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional out-of-band trusted ML-DSA-87 public key JSON file(s) (e.g. from `/v1/ca/public-key`)
        #[arg(long = "trusted-key")]
        trusted_keys: Vec<PathBuf>,
        /// Independently pinned verifier public keys with canAttestVerification
        #[arg(long = "trusted-runner")]
        trusted_runners: Vec<PathBuf>,
        /// Optional out-of-band pinned LMS/HSS release trust-roots JSON file (array of `ReleaseTrustRoot` or config object)
        #[arg(long)]
        trust_roots: Option<PathBuf>,
    },
}

fn register_trusted_key(registry: &mut KeyRegistry, kp: &ActorKeyPair) -> Result<(), String> {
    kp.validate_public()?;
    if let Some(existing) = registry.get(&kp.actor_id) {
        if existing.public_key_b64 != kp.public_key_b64 {
            return Err(format!(
                "Conflicting ML-DSA-87 public keys supplied for trusted signer '{}'",
                kp.actor_id
            ));
        }
        return Ok(());
    }
    registry.register_public_key(&kp.actor_id, &kp.public_key_b64);
    Ok(())
}

fn load_trusted_key_file(path: &Path) -> Result<Vec<ActorKeyPair>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Read trusted key {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid trusted key JSON {}: {e}", path.display()))?;
    if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| format!("Invalid ActorKeyPair array in {}: {e}", path.display()))
    } else {
        let kp: ActorKeyPair = serde_json::from_value(val)
            .map_err(|e| format!("Invalid ActorKeyPair in {}: {e}", path.display()))?;
        Ok(vec![kp])
    }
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

pub(crate) fn run(action: ProvenanceAction) -> Result<(), String> {
    match action {
        ProvenanceAction::Export {
            src_dir,
            store,
            remote: remote_url,
            token,
            cert,
            key,
            cert_chain,
            release_attestations,
            repo_uri,
            self_attest,
            out,
        } => {
            let bundle = if let Some(url) = remote_url {
                let parsed_cert = match cert {
                    Some(path) => {
                        let raw = fs::read(&path)
                            .map_err(|e| format!("Read cert {}: {e}", path.display()))?;
                        let c: ShortLivedCert = serde_json::from_slice(&raw)
                            .map_err(|e| format!("Invalid cert {}: {e}", path.display()))?;
                        Some(c)
                    }
                    None => None,
                };
                let parsed_key = match key {
                    Some(path) => {
                        let raw = fs::read(&path)
                            .map_err(|e| format!("Read key {}: {e}", path.display()))?;
                        let k: ActorKeyPair = serde_json::from_slice(&raw)
                            .map_err(|e| format!("Invalid key {}: {e}", path.display()))?;
                        Some(k)
                    }
                    None => None,
                };
                let parsed_chain = match cert_chain {
                    Some(path) => {
                        let raw = fs::read(&path)
                            .map_err(|e| format!("Read cert chain {}: {e}", path.display()))?;
                        serde_json::from_slice::<Vec<ShortLivedCert>>(&raw)
                            .map_err(|e| format!("Invalid cert chain {}: {e}", path.display()))?
                    }
                    None => Vec::new(),
                };
                let auth = if token.is_some() || parsed_cert.is_some() {
                    Some(remote::RemoteAuth {
                        bearer_token: token,
                        cert: parsed_cert,
                        cert_key: parsed_key,
                        cert_chain: parsed_chain,
                    })
                } else {
                    None
                };
                remote::fetch_provenance_url(&url, auth.as_ref())?
            } else {
                crate::service::fail_closed_if_service_enabled(
                    "provenance export",
                    Some(store.as_deref().unwrap_or(&src_dir)),
                    None,
                )?;
                let ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
                let mut atts = Vec::with_capacity(release_attestations.len());
                for path in release_attestations {
                    let raw = fs::read(&path)
                        .map_err(|e| format!("Read attestation {}: {e}", path.display()))?;
                    let att: LmsReleaseAttestation = serde_json::from_slice(&raw)
                        .map_err(|e| format!("Invalid attestation {}: {e}", path.display()))?;
                    atts.push(att);
                }
                let uri = repo_uri.unwrap_or_else(|| format!("ket://local/{}", ws.workspace_id()));
                let mut bundle = ws.export_provenance_bundle("ket-cli/slsa-v1", &uri, atts)?;
                if self_attest {
                    ws.attest_provenance(&mut bundle)?;
                }
                bundle
            };
            let encoded = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                write_atomic(&out_path, encoded.as_bytes())?;
                println!("Wrote SLSA provenance bundle to {}", out_path.display());
            } else {
                println!("{encoded}");
            }
        }
        ProvenanceAction::Verify {
            bundle,
            repo,
            trusted_keys,
            trusted_runners,
            trust_roots,
        } => {
            let raw = fs::read(&bundle)
                .map_err(|e| format!("Read provenance bundle {}: {e}", bundle.display()))?;
            let parsed: SlsaProvenanceBundle = serde_json::from_slice(&raw)
                .map_err(|e| format!("Invalid provenance bundle {}: {e}", bundle.display()))?;

            let mut registry = KeyRegistry::default();
            let has_ket_repo = repo.join(".ket").is_dir();
            if has_ket_repo {
                crate::service::fail_closed_if_service_enabled("provenance verify", Some(&repo), None)?;
                let ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full)?;
                for kp in ws.keys.keys.values() {
                    register_trusted_key(&mut registry, kp)?;
                }
                for ca in ws.trusted_cas.values() {
                    register_trusted_key(&mut registry, ca)?;
                }
            }
            for key_path in &trusted_keys {
                for kp in load_trusted_key_file(key_path)? {
                    register_trusted_key(&mut registry, &kp)?;
                }
            }

            let mut runners = std::collections::BTreeSet::new();
            for path in trusted_runners {
                for kp in load_trusted_key_file(&path)? {
                    register_trusted_key(&mut registry, &kp)?;
                    runners.insert(kp.actor_id);
                }
            }
            let resolved_trust_roots = match trust_roots {
                Some(path) => load_external_trust_roots(&path)?,
                None if has_ket_repo => load_pinned_release_trust_roots(&repo).unwrap_or_default(),
                None => Vec::new(),
            };

            let key_registry = (!registry.keys.is_empty()).then_some(&registry);
            let report =
                verify_with_runners(&parsed, key_registry, &resolved_trust_roots, &runners);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            if !report.ok {
                return Err(report.errors.join("; "));
            }
        }
    }
    Ok(())
}
