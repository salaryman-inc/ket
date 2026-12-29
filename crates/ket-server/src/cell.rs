//! `KetHub` cell settings. No secret is interpolated into a URL or diagnostic.
use ket_crypto::ActorKeyPair;
use ket_server::{parse_oidc_providers_json, OidcProviderConfig};

type Env<'a> = dyn Fn(&str) -> Option<String> + 'a;

fn required(env: &Env<'_>, name: &str) -> Result<String, String> {
    env(name)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("Missing {name}"))
}

pub(super) fn identity(env: &Env<'_>) -> Result<Option<ActorKeyPair>, String> {
    if env("KET_SERVER_KMS_CA_KEY_ID").is_some() {
        return Err("Replace the P-256 KMS signer setting with a KMS-encrypted ML-DSA-87 KET_SERVER_CA_KEY_JSON secret".into());
    }
    if env("KET_SERVER_CELL_ID").is_some() {
        required(env, "KET_SERVER_ADMIN_TOKEN")?;
        required(env, "KET_SERVER_CA_KEY_JSON")?;
    }
    env("KET_SERVER_CA_KEY_JSON")
        .map(|raw| {
            serde_json::from_str(&raw).map_err(|_| "Invalid KET_SERVER_CA_KEY_JSON".to_owned())
        })
        .transpose()
}

pub(super) fn database(env: &Env<'_>) -> Result<Option<postgres::Config>, String> {
    #[derive(serde::Deserialize)]
    struct Login {
        username: String,
        password: String,
    }
    if [
        "KET_SERVER_CELL_ID",
        "KET_SERVER_DB_HOST",
        "KET_SERVER_DB_PORT",
        "KET_SERVER_DB_NAME",
        "KET_SERVER_DB_SECRET_JSON",
    ]
    .iter()
    .all(|k| env(k).is_none())
    {
        return Ok(None);
    }
    let login: Login = serde_json::from_str(&required(env, "KET_SERVER_DB_SECRET_JSON")?)
        .map_err(|_| "Invalid KET_SERVER_DB_SECRET_JSON")?;
    if login.username.is_empty() || login.password.is_empty() {
        return Err("Empty cell database credentials".into());
    }
    let host = required(env, "KET_SERVER_DB_HOST")?;
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("Expected a database hostname".into());
    }
    let port = required(env, "KET_SERVER_DB_PORT")?
        .parse::<std::num::NonZeroU16>()
        .map_err(|_| "Invalid KET_SERVER_DB_PORT")?;
    let mut config = postgres::Config::new();
    config
        .host(&host)
        .port(port.get())
        .dbname(&required(env, "KET_SERVER_DB_NAME")?)
        .user(&login.username)
        .password(login.password)
        .ssl_mode(postgres::config::SslMode::Require);
    Ok(Some(config))
}

pub(super) fn providers(env: &Env<'_>) -> Result<Vec<OidcProviderConfig>, String> {
    if [
        "KET_SERVER_CELL_ID",
        "KET_SERVER_OIDC_ISSUER",
        "KET_SERVER_OIDC_AUDIENCE",
        "KET_SERVER_OIDC_DEFAULT_ORG",
        "KET_SERVER_OIDC_REPOS",
        "KET_SERVER_OIDC_SUBJECTS",
    ]
    .iter()
    .all(|k| env(k).is_none())
    {
        return Ok(vec![]);
    }
    let issuer = required(env, "KET_SERVER_OIDC_ISSUER")?;
    let org = required(env, "KET_SERVER_OIDC_DEFAULT_ORG")?;
    let list = |key| -> Result<Vec<String>, String> {
        let raw = env(key).unwrap_or_else(|| "[]".into());
        serde_json::from_str(&raw).map_err(|_| format!("Invalid {key}"))
    };
    let repos = list("KET_SERVER_OIDC_REPOS")?;
    for repo in &repos {
        let (owner, _) = ket_server::validate_namespace(repo).map_err(|e| e.to_string())?;
        if owner != org {
            return Err("OIDC repository outside configured organization".into());
        }
    }
    let subjects = list("KET_SERVER_OIDC_SUBJECTS")?;
    let config = serde_json::json!([{
        "providerId":"kethub-better-auth", "kind":"generic_oidc",
        "issuer":issuer, "audience":required(env,"KET_SERVER_OIDC_AUDIENCE")?,
        "defaultOrg":org, "allowedRepos":repos, "allowedSubjects":subjects,
        "jwksUri":format!("{}/.well-known/jwks.json",issuer.trim_end_matches('/')),
        "jwksCacheTtlSecs":300
    }]);
    parse_oidc_providers_json(&config.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_login_preserves_special_characters_and_requires_tls() {
        let db = database(&|k| {
            Some(
                match k {
                    "KET_SERVER_DB_HOST" => "db.example.test",
                    "KET_SERVER_DB_NAME" => "kethub",
                    "KET_SERVER_DB_PORT" => "5432",
                    "KET_SERVER_DB_SECRET_JSON" => r#"{"username":"ket","password":"p@ss:/?#%"}"#,
                    _ => return None,
                }
                .into(),
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(db.get_password(), Some(b"p@ss:/?#%".as_slice()));
        assert_eq!(db.get_ssl_mode(), postgres::config::SslMode::Require);
        assert_eq!(db.get_dbname(), Some("kethub"));
    }

    #[test]
    fn partial_cells_and_unsupported_signers_fail_closed() {
        let cell = |k: &str| (k == "KET_SERVER_CELL_ID").then(|| "test".into());
        assert!(database(&cell).is_err());
        assert!(providers(&cell).is_err());
        assert!(identity(&cell).is_err());
        assert!(identity(&|k| (k == "KET_SERVER_KMS_CA_KEY_ID").then(|| "old".into())).is_err());
        let bad = database(&|k| (k == "KET_SERVER_DB_SECRET_JSON").then(|| "private-value".into()))
            .unwrap_err();
        assert!(!bad.contains("private-value"));
    }

    #[test]
    fn shared_identity_and_oidc_bootstrap() {
        let kp = ActorKeyPair::generate("ket-server-ca").unwrap();
        let env = |k: &str| {
            Some(match k {
                "KET_SERVER_CA_KEY_JSON" => serde_json::to_string(&kp).unwrap(),
                "KET_SERVER_OIDC_ISSUER" => "https://kethub.dev".into(),
                "KET_SERVER_OIDC_AUDIENCE" => "kethub-api".into(),
                "KET_SERVER_OIDC_DEFAULT_ORG" => "salaryman".into(),
                _ => return None,
            })
        };
        let p = providers(&env).unwrap();
        assert_eq!(p[0].provider_id, "kethub-better-auth");
        assert_eq!(p[0].default_org, "salaryman");
        assert_eq!(p[0].allowed_subjects, Some(vec![]));
        for _ in 0..2 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = ket_server::KetServerConfig::with_ca(
                dir.path(),
                "127.0.0.1:0",
                "test",
                identity(&env).unwrap(),
            )
            .unwrap();
            assert_eq!(cfg.ca_keys.public_key_b64, kp.public_key_b64);
            assert!(!dir.path().join("ca-key.json").exists());
        }
    }
}
