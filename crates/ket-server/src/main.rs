//! `ket-server` binary entrypoint for hosting multi-tenant Ket repositories,
//! OIDC/SSO short-lived CA, and observability endpoints.

mod cell;

use clap::Parser;
use ket_core::KetTelemetryLayer;
use ket_server::{
    is_loopback_bind_addr, load_oidc_providers_from_path, migrate_json_dir_to_metadata_store,
    open_metadata_store_from_url, redact_database_url, resolve_admin_token, KetServerConfig,
    KetServerHandle, ResolvedAdminToken, S3Config, S3ObjectStore, TlsConfig,
};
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
    /// File path to load or persist a generated `0o600` admin bearer token (or `KET_SERVER_ADMIN_TOKEN_FILE`)
    #[arg(long)]
    admin_token_file: Option<PathBuf>,
    /// JSON file defining OIDC/SSO identity providers to register at startup (or `KET_SERVER_OIDC_CONFIG`)
    #[arg(long)]
    oidc_config: Option<PathBuf>,
    /// PEM TLS certificate file path (or `KET_SERVER_TLS_CERT`)
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// PEM TLS private key file path (or `KET_SERVER_TLS_KEY`)
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Explicitly allow plaintext HTTP on non-loopback interfaces when TLS is terminated by a reverse proxy
    #[arg(long)]
    allow_insecure_http: bool,
    /// Override Tokio async runtime worker thread count
    #[arg(long)]
    worker_threads: Option<usize>,
    /// Override bounded concurrent blocking-task limit
    #[arg(long)]
    max_blocking_tasks: Option<usize>,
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
    /// Optional S3-compatible prefix
    #[arg(long, default_value = "")]
    s3_prefix: String,
    /// Optional SQL metadata database URL (`sqlite:///path/to/ket.db` or `postgres://...`, or `KET_SERVER_DATABASE_URL`)
    #[arg(long)]
    database_url: Option<String>,
    /// Migrate existing `LocalJsonMetadataStore` records from `<data-dir>/meta` into `--database-url` at startup
    #[arg(long)]
    migrate_from_json: bool,
}

fn env_truthy(val: Option<String>) -> bool {
    val.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn build_server_config(
    cli: &Cli,
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<(KetServerConfig, ResolvedAdminToken), String> {
    let tls_cert = cli
        .tls_cert
        .clone()
        .or_else(|| env_get("KET_SERVER_TLS_CERT").map(PathBuf::from));
    let tls_key = cli
        .tls_key
        .clone()
        .or_else(|| env_get("KET_SERVER_TLS_KEY").map(PathBuf::from));
    let allow_insecure_http =
        cli.allow_insecure_http || env_truthy(env_get("KET_SERVER_ALLOW_INSECURE_HTTP"));

    let tls = match (tls_cert, tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let tls_cfg = TlsConfig {
                cert_path,
                key_path,
            };
            tls_cfg.validate()?;
            Some(tls_cfg)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("Both --tls-cert and --tls-key must be provided together".into());
        }
        (None, None) => {
            if !is_loopback_bind_addr(&cli.listen) && !allow_insecure_http {
                return Err(format!(
                    "Refusing to listen on non-loopback address '{}' without TLS; provide --tls-cert/--tls-key or pass --allow-insecure-http when terminating TLS at a reverse proxy",
                    cli.listen
                ));
            }
            None
        }
    };

    let token_file = cli
        .admin_token_file
        .clone()
        .or_else(|| env_get("KET_SERVER_ADMIN_TOKEN_FILE").map(PathBuf::from));
    let resolved_token = resolve_admin_token(
        cli.admin_token.clone(),
        env_get("KET_SERVER_ADMIN_TOKEN"),
        token_file,
        &cli.data_dir,
    )?;

    let shared = cell::identity(&env_get)?;
    let mut cfg =
        KetServerConfig::with_ca(&cli.data_dir, &cli.listen, &resolved_token.token, shared)?;
    let database_url = cli
        .database_url
        .clone()
        .or_else(|| env_get("KET_SERVER_DATABASE_URL"))
        .filter(|u| !u.trim().is_empty());
    let cell_db = cell::database(&env_get)?;
    if cell_db.is_some() && database_url.is_some() {
        return Err("Specify either a database URL or cell database settings".into());
    }
    if cell_db.is_some() || database_url.is_some() {
        let db_url = database_url.as_deref().unwrap_or("PostgreSQL cell");
        let sql_meta: Arc<dyn ket_server::MetadataStore> = if let Some(config) = cell_db {
            let ca = env_get("KET_SERVER_DB_CA_FILE").map(PathBuf::from);
            let backend = ket_server::PostgresSqlBackend::connect_config(config, ca.as_deref())
                .map_err(|e| format!("Cell database: {e}"))?;
            Arc::new(ket_server::StructuredSqlMetadataStore::new(backend))
        } else {
            open_metadata_store_from_url(db_url)
                .map_err(|e| format!("Failed to open SQL metadata store: {e}"))?
        };
        if cli.migrate_from_json {
            let json_meta_dir = cli.data_dir.join("meta");
            if json_meta_dir.exists() {
                let report = migrate_json_dir_to_metadata_store(&json_meta_dir, sql_meta.as_ref())
                    .map_err(|e| format!("Metadata migration failed: {e}"))?;
                eprintln!(
                    "Migrated JSON metadata to SQL ({}): orgs={}, repos={}, audit_entries={}, tokens={}, certs={}, crl={}, outbox_events={}",
                    redact_database_url(db_url),
                    report.orgs,
                    report.repos,
                    report.audit_entries,
                    report.tenant_tokens,
                    report.delegated_certs,
                    report.crl_migrated,
                    report.event_outbox_entries
                );
            }
        }
        cfg.metadata_store = sql_meta;
    }
    cfg.tls = tls;
    cfg.worker_threads = cli.worker_threads;
    cfg.max_blocking_tasks = cli.max_blocking_tasks;

    let oidc_config_path = cli
        .oidc_config
        .clone()
        .or_else(|| env_get("KET_SERVER_OIDC_CONFIG").map(PathBuf::from));
    if let Some(oidc_path) = oidc_config_path {
        cfg.oidc_providers = load_oidc_providers_from_path(&oidc_path)?;
    } else {
        cfg.oidc_providers = cell::providers(&env_get)?;
    }

    if let Some(ref endpoint) = cli.s3_endpoint {
        let bucket = cli
            .s3_bucket
            .clone()
            .ok_or("--s3-bucket is required when --s3-endpoint is set")?;
        let access_key_id = env_get("AWS_ACCESS_KEY_ID")
            .ok_or("AWS_ACCESS_KEY_ID must be set for S3 object store")?;
        let secret_access_key = env_get("AWS_SECRET_ACCESS_KEY")
            .ok_or("AWS_SECRET_ACCESS_KEY must be set for S3 object store")?;
        let session_token = env_get("AWS_SESSION_TOKEN");
        cfg.object_store = Arc::new(
            S3ObjectStore::new(S3Config {
                endpoint: endpoint.clone(),
                region: cli.s3_region.clone(),
                bucket,
                prefix: cli.s3_prefix.clone(),
                access_key_id,
                secret_access_key,
                session_token,
                path_style: true,
            })
            .with_presigning(env_get("KET_SERVER_S3_PRESIGN").as_deref() == Some("1")),
        );
    }

    Ok((cfg, resolved_token))
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(&cli) {
        eprintln!("ket-server error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    let (cfg, resolved_token) = build_server_config(cli, |k| std::env::var(k).ok())?;
    let oidc_count = cfg.oidc_providers.len();
    let telemetry = cfg.telemetry.clone();
    let _ = tracing_subscriber::registry()
        .with(KetTelemetryLayer::new(telemetry.clone()))
        .try_init();

    let server = KetServerHandle::start(cfg)?;
    if let Some(ref path) = resolved_token.persisted_path {
        eprintln!("ket-server admin token file: {}", path.display());
    }

    println!("ket-server listening at {}", server.addr);
    println!("  CA public key:  GET {}/v1/ca/public-key", server.addr);
    println!("  CA CRL:         GET {}/v1/ca/crl", server.addr);
    println!("  Metrics:        GET {}/v1/metrics", server.addr);
    println!("  OIDC providers: {oidc_count} configured");
    if let Some(ref otlp) = cli.otlp_endpoint {
        println!("  OTLP export:    {otlp}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use ket_server::Ed25519OidcSigner;
    use std::fs;
    use tempfile::tempdir;

    fn sample_cli(data_dir: PathBuf, listen: &str) -> Cli {
        Cli {
            data_dir,
            listen: listen.to_string(),
            admin_token: None,
            admin_token_file: None,
            oidc_config: None,
            tls_cert: None,
            tls_key: None,
            allow_insecure_http: false,
            worker_threads: None,
            max_blocking_tasks: None,
            otlp_endpoint: None,
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_bucket: None,
            s3_prefix: String::new(),
            database_url: None,
            migrate_from_json: false,
        }
    }

    #[test]
    fn bootstrap_persists_and_reloads_generated_admin_token_with_private_permissions() {
        let dir = tempdir().unwrap();
        let cli = sample_cli(dir.path().to_path_buf(), "127.0.0.1:0");

        let (cfg1, resolved1) = build_server_config(&cli, |_| None).unwrap();
        assert!(resolved1.generated);
        assert!(resolved1.token.starts_with("ket_admin_"));
        let token_path = resolved1.persisted_path.unwrap();
        assert_eq!(token_path, dir.path().join("admin-token"));
        assert_eq!(cfg1.admin_token, resolved1.token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (cfg2, resolved2) = build_server_config(&cli, |_| None).unwrap();
        assert!(!resolved2.generated);
        assert_eq!(resolved2.token, resolved1.token);
        assert_eq!(cfg2.admin_token, resolved1.token);
    }

    #[test]
    fn bootstrap_loads_oidc_config_and_enforces_tls_guardrails() {
        let dir = tempdir().unwrap();
        let signer = Ed25519OidcSigner::generate("boot-idp").unwrap();
        let oidc_path = dir.path().join("oidc.json");
        let oidc_json = serde_json::json!({
            "providers": [{
                "providerId": "gha-boot",
                "kind": "git_hub_actions",
                "issuer": "https://token.actions.githubusercontent.com",
                "audience": "ket-server",
                "defaultOrg": "acme",
                "allowedRepos": ["acme/app"],
                "allowedRepositoryOwnerIds": ["42"],
                "staticJwks": signer.jwks()
            }]
        });
        fs::write(&oidc_path, serde_json::to_vec_pretty(&oidc_json).unwrap()).unwrap();

        let mut cli = sample_cli(dir.path().to_path_buf(), "0.0.0.0:4180");
        cli.oidc_config = Some(oidc_path);
        let err = build_server_config(&cli, |_| None).unwrap_err();
        assert!(err.contains("non-loopback"));

        cli.allow_insecure_http = true;
        let (cfg, _) = build_server_config(&cli, |_| None).unwrap();
        assert_eq!(cfg.oidc_providers.len(), 1);
        assert_eq!(cfg.oidc_providers[0].provider_id, "gha-boot");

        let mut partial_tls = sample_cli(dir.path().to_path_buf(), "127.0.0.1:0");
        partial_tls.tls_cert = Some(dir.path().join("cert.pem"));
        let err = build_server_config(&partial_tls, |_| None).unwrap_err();
        assert!(err.contains("--tls-cert"));

        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(
            &key_path,
            "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let mut insecure_key_cli = sample_cli(dir.path().to_path_buf(), "127.0.0.1:0");
            insecure_key_cli.tls_cert = Some(cert_path.clone());
            insecure_key_cli.tls_key = Some(key_path.clone());
            let err = build_server_config(&insecure_key_cli, |_| None).unwrap_err();
            assert!(err.contains("insecure permissions"));

            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut tls_cli = sample_cli(dir.path().to_path_buf(), "127.0.0.1:0");
        tls_cli.tls_cert = Some(cert_path);
        tls_cli.tls_key = Some(key_path);
        let (tls_cfg, _) = build_server_config(&tls_cli, |_| None).unwrap();
        assert!(tls_cfg.tls.is_some());
        let start_err = KetServerHandle::start(tls_cfg).unwrap_err();
        assert!(start_err.contains("TLS certificate and key validated"));
    }

    #[test]
    fn bootstrap_database_url_sqlite_and_json_migration_wire_cleanly() {
        use ket_server::MetadataStore;
        let dir = tempdir().unwrap();
        let meta_dir = dir.path().join("meta");
        let json_store = ket_server::LocalJsonMetadataStore::open(&meta_dir).unwrap();
        json_store
            .upsert_org(ket_server::OrgRecord {
                org_id: "acme".to_string(),
                display_name: "Acme".to_string(),
                version: 0,
                policy: ket_crypto::OrgCapabilityPolicy::new(
                    "acme",
                    ket_crypto::CapabilityPolicy::default(),
                ),
                retention_policy: ket_server::RetentionQuotaPolicy::default(),
                created_at: 100,
            })
            .unwrap();

        let db_path = dir.path().join("ket.sqlite");
        let mut cli = sample_cli(dir.path().to_path_buf(), "127.0.0.1:0");
        cli.database_url = Some(format!("sqlite://{}", db_path.display()));
        cli.migrate_from_json = true;
        let (cfg, _) = build_server_config(&cli, |_| None).unwrap();
        assert!(cfg.metadata_store.get_org("acme").unwrap().is_some());
    }
}
