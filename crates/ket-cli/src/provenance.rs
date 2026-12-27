//! CLI commands for exporting and verifying SLSA v1.0 / audit provenance bundles.

use clap::Subcommand;
use ket_crypto::{
    verify_slsa_provenance_bundle, LmsReleaseAttestation, ShortLivedCert, SlsaProvenanceBundle,
};
use ket_daemon::{
    load_pinned_release_trust_roots, remote, write_atomic, KetWorkspaceServer, McpProfile,
};
use std::fs;
use std::path::PathBuf;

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
        /// Optional RFC 8554 LMS/HSS release attestation JSON file(s) to link into local exports
        #[arg(long = "release-attestation")]
        release_attestations: Vec<PathBuf>,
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
    },
}

pub(crate) fn run(action: ProvenanceAction) -> Result<(), String> {
    match action {
        ProvenanceAction::Export {
            src_dir,
            store,
            remote: remote_url,
            token,
            cert,
            release_attestations,
            repo_uri,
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
                let auth = if token.is_some() || parsed_cert.is_some() {
                    Some(remote::RemoteAuth {
                        bearer_token: token,
                        cert: parsed_cert,
                    })
                } else {
                    None
                };
                remote::fetch_provenance_url(&url, auth.as_ref())?
            } else {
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
                ws.export_provenance_bundle("ket-cli/slsa-v1", &uri, atts)?
            };
            let encoded = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                write_atomic(&out_path, encoded.as_bytes())?;
                println!("Wrote SLSA provenance bundle to {}", out_path.display());
            } else {
                println!("{encoded}");
            }
            Ok(())
        }
        ProvenanceAction::Verify { bundle, repo } => {
            let raw = fs::read(&bundle)
                .map_err(|e| format!("Read provenance bundle {}: {e}", bundle.display()))?;
            let parsed: SlsaProvenanceBundle = serde_json::from_slice(&raw)
                .map_err(|e| format!("Invalid provenance bundle {}: {e}", bundle.display()))?;
            let trust_roots = load_pinned_release_trust_roots(&repo).unwrap_or_default();
            let ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full).ok();
            let report = verify_slsa_provenance_bundle(
                &parsed,
                ws.as_ref().map(|w| &w.keys),
                &trust_roots,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            if !report.ok {
                return Err(report.errors.join("; "));
            }
            Ok(())
        }
    }
}
