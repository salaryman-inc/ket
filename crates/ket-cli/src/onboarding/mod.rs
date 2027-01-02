mod checkout;
mod device;

pub(super) use checkout::CloneArgs;
use device::Device;
use ket_agent::{CertRenewalContext, CertRenewalError, CertRenewer, RenewedCredential};
use ket_crypto::{
    persistence::{write_private, WorkspaceLock},
    ActorEncryptionKeyPair, ActorKeyPair, CertScope, ShortLivedCert, SignedCrl,
};
use ket_workspace::remote::{self, RemoteAuth};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(clap::Args)]
pub(crate) struct Login {
    /// Server origin or full /v1/repos/ORG/REPO URL
    server: String,
    /// ORG/REPO (or `KET_REPO`)
    #[arg(long)]
    repo: Option<String>,
    /// File containing a renewable OIDC ID token (otherwise `KET_OIDC_TOKEN` or device flow)
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Device provider issuer (or `KET_OIDC_ISSUER`)
    #[arg(long)]
    issuer: Option<String>,
    /// Public device client ID (or `KET_OIDC_CLIENT_ID`)
    #[arg(long)]
    client_id: Option<String>,
    #[arg(long, default_value_t = 900)]
    ttl_secs: u64,
}

#[derive(Serialize, Deserialize)]
enum Source {
    Environment,
    File(PathBuf),
    Device(Device),
}

impl Source {
    fn token(&mut self) -> Result<String, String> {
        let token = match self {
            Self::Environment => env::var("KET_OIDC_TOKEN")
                .map_err(|_| "Set KET_OIDC_TOKEN or run ket login again")?,
            Self::File(path) => {
                fs::read_to_string(path).map_err(|_| "Cannot read OIDC token file")?
            }
            Self::Device(device) => device.refresh()?,
        };
        Ok(token.trim().to_owned())
    }
}

#[derive(Serialize, Deserialize)]
struct Identity {
    key: ActorKeyPair,
    encryption: ActorEncryptionKeyPair,
    ca: ActorKeyPair,
}

#[derive(Serialize, Deserialize)]
struct Session {
    server: String,
    repo: String,
    ttl_secs: u64,
    source: Source,
    cert: ShortLivedCert,
    crl: SignedCrl,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Issued {
    cert: ShortLivedCert,
    ca_public_key: ActorKeyPair,
    crl: SignedCrl,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn http() -> ureq::Agent {
    remote::build_remote_http_agent(Duration::from_secs(5), Duration::from_secs(20))
}

fn read_response<T: DeserializeOwned>(
    mut response: ureq::http::Response<ureq::Body>,
) -> Result<T, String> {
    if response.status() != 200 {
        return Err(format!(
            "Authentication request failed (HTTP {})",
            response.status().as_u16()
        ));
    }
    response
        .body_mut()
        .with_config()
        .limit(2 * 1024 * 1024)
        .read_json()
        .map_err(|_| "Invalid authentication response".into())
}

fn validate_url(url: &str) -> Result<(), String> {
    if url.contains(['@', '#', '?', '\\'])
        || url.trim() != url
        || url.parse::<ureq::http::Uri>().is_err()
    {
        return Err("Invalid authentication URL".into());
    }
    remote::validate_remote_http_url(url, false)
        .map_err(|_| "Expected HTTPS or loopback HTTP".into())
}

fn home() -> Result<PathBuf, String> {
    env::var_os("KET_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|h| h.join(".ket")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "Set an absolute KET_HOME".into())
}

fn identities() -> Result<PathBuf, String> {
    let root = home()?.join("identities");
    if root.is_symlink() {
        return Err("Unsafe identity directory link".into());
    }
    Ok(root)
}

fn server_dir(server: &str) -> Result<PathBuf, String> {
    validate_url(server)?;
    let (_, host) = server.split_once("://").ok_or("Expected server origin")?;
    if host.contains('/') {
        return Err("Expected server origin without a path".into());
    }
    let root = identities()?;
    let name = format!(
        "{}-{}",
        host.replace([':', '[', ']'], "_"),
        hex::encode(Sha256::digest(server))
    );
    let dir = root.join(name);
    if dir.is_symlink() {
        return Err("Unsafe identity directory link".into());
    }
    Ok(dir)
}

fn lock(dir: &Path) -> Result<WorkspaceLock, String> {
    ket_crypto::persistence::ensure_directory(dir)?;
    if crate::find_ket_workspace_root(dir.canonicalize().map_err(|e| e.to_string())?.as_path())
        .is_some()
    {
        return Err("Set KET_HOME outside the workspace".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    WorkspaceLock::acquire(dir)
}

fn save(path: &Path, value: &impl Serialize, replace: bool) -> Result<(), String> {
    write_private(
        path,
        &serde_json::to_vec(value).map_err(|e| e.to_string())?,
        replace,
    )
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|_| "Missing identity or session, run ket login")?;
    if !meta.is_file() {
        return Err("Unsafe identity file".into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
        return Err("Unsafe identity permissions, expected 0600".into());
    }
    serde_json::from_slice(&fs::read(path).map_err(|_| "Cannot read identity file")?)
        .map_err(|_| "Invalid login data".into())
}

fn issue(
    server: &str,
    repo: &str,
    ttl_secs: u64,
    token: &str,
    key: &ActorKeyPair,
    ca: &ActorKeyPair,
) -> Result<Issued, String> {
    let (org, name) = repo.split_once('/').ok_or("Expected ORG/REPO")?;
    let scope = CertScope {
        can_sync_remote: true,
        can_land_lens: true,
        allowed_repos: vec![repo.into()],
        ..CertScope::default()
    };
    let response = http()
        .post(format!("{server}/v1/ca/issue"))
        .send_json(json!({
            "org":org,"repo":name,"idToken":token,"ttlSecs":ttl_secs,
            "subjectPublicKeyB64":key.public_key_b64,"requestedScope":scope
        }))
        .map_err(|_| "CA issue request failed")?;
    let issued: Issued = read_response(response)?;
    if issued.ca_public_key.actor_id != ca.actor_id
        || issued.ca_public_key.public_key_b64 != ca.public_key_b64
    {
        return Err("CA public key mismatch".into());
    }
    verify(&issued.cert, &issued.crl, key, ca, repo)?;
    Ok(issued)
}

fn verify(
    cert: &ShortLivedCert,
    crl: &SignedCrl,
    key: &ActorKeyPair,
    ca: &ActorKeyPair,
    repo: &str,
) -> Result<(), String> {
    if cert.subject_public_key_b64 != key.public_key_b64
        || !cert
            .scope
            .as_ref()
            .is_some_and(|s| s.allowed_repos == [repo] && s.can_sync_remote && s.can_land_lens)
    {
        return Err("CA certificate key or repository scope mismatch".into());
    }
    let roots = std::collections::BTreeMap::from([(ca.actor_id.clone(), ca.clone())]);
    ket_crypto::verify_crl_offline(&roots, crl)?;
    ket_crypto::verify_cert_chain_with_crl(
        &roots,
        &[],
        std::slice::from_ref(crl),
        now(),
        cert,
        &[],
    )?;
    Ok(())
}

impl Login {
    pub(crate) fn run(self) -> Result<(), String> {
        let url = self.server.trim_end_matches('/');
        let (server, repo) = if let Some((server, repo)) = url.split_once("/v1/repos/") {
            if self.repo.is_some() {
                return Err("Specify repository only once".into());
            }
            (server, repo.to_owned())
        } else {
            (
                url,
                self.repo
                    .or_else(|| env::var("KET_REPO").ok())
                    .ok_or("Provide --repo ORG/REPO or a full repository URL")?,
            )
        };
        remote::remote_config(format!("{server}/v1/repos/{repo}"))?;
        let dir = server_dir(server)?;
        let ca = ket_agent::fetch_ca_public_key(server)?;
        let (token, source) = if self.token_file.is_some()
            || env::var_os("KET_OIDC_TOKEN").is_some()
        {
            let mut source = match self.token_file {
                Some(path) => Source::File(
                    path.canonicalize()
                        .map_err(|_| "Cannot locate token file")?,
                ),
                None => Source::Environment,
            };
            (source.token()?, source)
        } else {
            let issuer = self
                .issuer
                .or_else(|| env::var("KET_OIDC_ISSUER").ok())
                .ok_or("Provide --issuer and --client-id for device login or use --token-file")?;
            let client = self
                .client_id
                .or_else(|| env::var("KET_OIDC_CLIENT_ID").ok())
                .ok_or("Missing --client-id")?;
            let (token, device) = Device::authorize(&issuer, client)?;
            (token, Source::Device(device))
        };
        let _guard = lock(&dir)?;
        let path = dir.join("identity.json");
        let previous: Option<Identity> = path
            .try_exists()
            .map_err(|e| e.to_string())?
            .then(|| load(&path))
            .transpose()?;
        let mut key = if let Some(identity) = previous {
            if identity.ca.actor_id != ca.actor_id
                || identity.ca.public_key_b64 != ca.public_key_b64
            {
                return Err("Pinned CA changed".into());
            }
            identity.encryption.verify_binding(&identity.key)?;
            identity.key
        } else {
            ActorKeyPair::generate("pending")?
        };
        let issued = issue(server, &repo, self.ttl_secs, &token, &key, &ca)?;
        if path.exists() {
            if key.actor_id != issued.cert.actor_id {
                return Err("OIDC actor differs from saved identity".into());
            }
        } else {
            key.actor_id.clone_from(&issued.cert.actor_id);
            save(
                &path,
                &Identity {
                    encryption: ActorEncryptionKeyPair::generate_bound(&key)?,
                    key,
                    ca,
                },
                false,
            )?;
        }
        let session = Session {
            server: server.into(),
            repo,
            source,
            ttl_secs: self.ttl_secs,
            cert: issued.cert,
            crl: issued.crl,
        };
        save(&dir.join("session.json"), &session, true)?;
        save(&identities()?.join("active.json"), &server, true)?;
        session.show();
        Ok(())
    }
}

impl Session {
    fn show(&self) {
        println!(
            "{}",
            json!({"server":self.server,"actor":self.cert.actor_id,"expiresAt":self.cert.not_after,"scope":self.cert.scope})
        );
    }
}

pub(super) fn whoami(server: Option<String>) -> Result<(), String> {
    let server = match server {
        Some(s) => s,
        None => load(&identities()?.join("active.json"))?,
    };
    let dir = server_dir(server.trim_end_matches('/'))?;
    load::<Session>(&dir.join("session.json"))?.show();
    Ok(())
}

pub(super) fn logout(server: &str) -> Result<(), String> {
    let server = server.trim_end_matches('/');
    let dir = server_dir(server)?;
    if !dir.exists() {
        return Ok(());
    }
    let _guard = lock(&dir)?;
    let path = dir.join("session.json");
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    let active = identities()?.join("active.json");
    if load::<String>(&active).as_deref() == Ok(server) {
        fs::remove_file(active).map_err(|e| e.to_string())?;
    }
    Ok(())
}

struct Credentials {
    identity: Identity,
    session: Session,
}

impl Credentials {
    fn auth(self) -> RemoteAuth {
        RemoteAuth::with_cert(self.session.cert, self.identity.key)
    }
}

fn credentials(url: &str, renew: Option<&str>) -> Result<Option<Credentials>, String> {
    if !remote::is_http_remote(url) {
        return Ok(None);
    }
    let Ok(target) = remote::remote_config(url.to_owned()) else {
        return Ok(None);
    };
    let (server, repo) = target
        .url
        .split_once("/v1/repos/")
        .ok_or("Invalid repository URL")?;
    let dir = server_dir(server)?;
    let path = dir.join("session.json");
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let _guard = lock(&dir)?;
    let mut session: Session = load(&path)?;
    if session.server != server || session.repo != repo {
        return Ok(None);
    }
    let identity: Identity = load(&dir.join("identity.json"))?;
    identity.encryption.verify_binding(&identity.key)?;
    if session.cert.actor_id != identity.key.actor_id {
        return Err("Session actor mismatch".into());
    }
    let margin = (session.ttl_secs / 5).clamp(1, 300);
    if renew == Some(&session.cert.cert_id)
        || session.cert.not_after <= now() + margin
        || session.crl.next_update <= now()
    {
        let roots =
            std::collections::BTreeMap::from([(identity.ca.actor_id.clone(), identity.ca.clone())]);
        if ket_crypto::verify_signed_cert_offline(
            &roots,
            &[],
            session.cert.not_before,
            &session.cert,
        ) != ket_crypto::CertDecision::Valid
            || session.cert.subject_public_key_b64 != identity.key.public_key_b64
        {
            return Err("Invalid saved certificate".into());
        }
        let token = session.source.token()?;
        if matches!(session.source, Source::Device(_)) {
            save(&path, &session, true)?;
        }
        let issued = issue(
            server,
            repo,
            session.ttl_secs,
            &token,
            &identity.key,
            &identity.ca,
        )?;
        if issued.cert.actor_id != session.cert.actor_id
            || issued.crl.sequence < session.crl.sequence
        {
            return Err("Refusing changed actor or stale CRL".into());
        }
        ket_agent::verify_non_widened_scope(&session.cert, &issued.cert)?;
        session.cert = issued.cert;
        session.crl = issued.crl;
        save(&path, &session, true)?;
    }
    verify(
        &session.cert,
        &session.crl,
        &identity.key,
        &identity.ca,
        repo,
    )?;
    Ok(Some(Credentials { identity, session }))
}

pub(super) fn auth(url: &str) -> Result<Option<RemoteAuth>, String> {
    Ok(credentials(url, None)?.map(Credentials::auth))
}

#[derive(Debug)]
struct SessionRenewer(String);

impl CertRenewer for SessionRenewer {
    fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
        let c = credentials(&self.0, Some(&ctx.current_cert.cert_id))
            .map_err(CertRenewalError::Permanent)?
            .ok_or_else(|| CertRenewalError::Permanent("Run ket login again".into()))?;
        Ok(RenewedCredential {
            cert: c.session.cert,
            crl: Some(c.session.crl),
            ca_public_key: Some(c.identity.ca),
            chain: vec![],
        })
    }
}

pub(super) fn agent_signer(margin: f64, seconds: u64) -> Result<ket_agent::AgentSigner, String> {
    if !margin.is_finite() || margin <= 0.0 || margin > 0.9 || seconds == 0 {
        return Err("Invalid certificate renewal margin".into());
    }
    let (src, store, _, _) = crate::daily::resolve_workspace_context(None, None)?;
    crate::service::fail_closed_if_service_enabled(
        "agent-proxy (workspace-login credential lookup; pass --cert and --key)",
        Some(store.as_deref().unwrap_or(&src)),
        None,
    )?;
    let ws = ket_workspace::KetWorkspaceServer::new(src, store, ket_workspace::McpProfile::Full)?;
    let url = &ws
        .remotes
        .get("origin")
        .ok_or("Missing origin, specify --cert and --key")?
        .url;
    let c = credentials(url, None)?.ok_or("Run ket login for origin")?;
    if ws
        .trusted_cas
        .get(&c.identity.ca.actor_id)
        .is_none_or(|ca| ca.public_key_b64 != c.identity.ca.public_key_b64)
        || ws.local_signer()?.public_key_b64 != c.identity.key.public_key_b64
    {
        return Err("Workspace identity does not match login".into());
    }
    let config = ket_agent::CertRenewalConfig::default()
        .with_margin(margin, Duration::from_secs(seconds))
        .with_trusted_ca(&c.identity.ca)
        .with_initial_crl(c.session.crl);
    Ok(ket_agent::AgentSigner::new(c.identity.key, c.session.cert)?
        .with_cert_renewal(std::sync::Arc::new(SessionRenewer(url.clone())), config))
}
