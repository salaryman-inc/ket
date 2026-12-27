//! `ket-server` binary entrypoint for hosting multi-tenant Ket repositories,
//! OIDC/SSO short-lived CA, and observability endpoints.

use clap::Parser;
use ket_core::KetTelemetryLayer;
use ket_server::{KetServerConfig, KetServerHandle, S3Config, S3ObjectStore};
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, Parser)]
#[command(
    name = "ket-server",
    version = env!("CARGO_PKG_VERSION"),
    about = "Hosted multi-tenant Ket server, OIDC/SSO short-lived CA, and observability hub"
)]
struct Cli {
    /// Directory for durable local object storage, metadata, and CA key state
    #[arg(long, default_value = "./ket-server-data")]
    data_dir: PathBuf,
    /// Socket address to listen on (e.g. 127.0.0.1:4180)
    #[arg(long, default_value = "127.0.0.1:4180")]
    listen: String,
    /// Admin bearer token for org/repo management and CRL revocation (or `KET_SERVER_ADMIN_TOKEN`)
    #[arg(long)]
    admin_token: Option<String>,
    /// Optional OTLP/HTTP JSON trace collector endpoint (e.g. `<http://127.0.0.1:4318/v1/traces>`)
    #[arg(long)]
    otlp_endpoint: Option<String>,
    /// Optional S3-compatible endpoint URL (enables `S3ObjectStore` instead of local disk objects)
    #[arg(long)]
    s3_endpoint: Option<String>,
    #[arg(long, default_value = "us-east-1")]
    s3_region: String,
    #[arg(long)]
    s3_bucket: Option<String>,
    #[arg(long, default_value = "")]
    s3_prefix: String,
}

fn generate_admin_token() -> Result<String, String> {
    let mut bytes = [0u8; 24];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(format!("ket_admin_{}", hex::encode(bytes)))
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("ket-server error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let admin_token = cli
        .admin_token
        .or_else(|| std::env::var("KET_SERVER_ADMIN_TOKEN").ok())
        .map_or_else(generate_admin_token, Ok)?;

    let mut cfg = KetServerConfig::local(&cli.data_dir, &cli.listen, &admin_token)?;

    if let Some(endpoint) = cli.s3_endpoint {
        let bucket = cli
            .s3_bucket
            .ok_or("--s3-bucket is required when --s3-endpoint is set")?;
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID")
            .map_err(|_| "AWS_ACCESS_KEY_ID must be set for S3 object store")?;
        let secret_access_key = std::env::var("AWS_SECRET_ACCESS_KEY")
            .map_err(|_| "AWS_SECRET_ACCESS_KEY must be set for S3 object store")?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();
        cfg.object_store = Arc::new(S3ObjectStore::new(S3Config {
            endpoint,
            region: cli.s3_region,
            bucket,
            prefix: cli.s3_prefix,
            access_key_id,
            secret_access_key,
            session_token,
            path_style: true,
        }));
    }

    let telemetry = cfg.telemetry.clone();
    let _ = tracing_subscriber::registry()
        .with(KetTelemetryLayer::new(telemetry.clone()))
        .try_init();

    let server = KetServerHandle::start(cfg)?;
    println!("ket-server listening at {}", server.addr);
    println!("  CA public key: GET {}/v1/ca/public-key", server.addr);
    println!("  CA CRL:        GET {}/v1/ca/crl", server.addr);
    println!("  Metrics:       GET {}/v1/metrics", server.addr);
    if let Some(ref otlp) = cli.otlp_endpoint {
        println!("  OTLP export:   {otlp}");
    }

    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        if let Some(ref otlp) = cli.otlp_endpoint {
            if let Err(err) = ket_server::export_otlp_traces_http(&telemetry, otlp) {
                eprintln!("OTLP export warning: {err}");
            }
        }
    }
}
