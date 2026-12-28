use super::{http, read_response, validate_url};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    device_authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Deserialize)]
struct Challenge {
    verification_uri: String,
    user_code: String,
    device_code: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
    refresh_token: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Device {
    client_id: String,
    endpoint: String,
    refresh_token: Option<String>,
}

fn form(url: &str, fields: &[(&str, &str)]) -> Result<ureq::http::Response<ureq::Body>, String> {
    validate_url(url)?;
    http()
        .post(url)
        .send_form(fields.iter().copied())
        .map_err(|_| "OIDC request failed".into())
}

impl Device {
    pub(super) fn authorize(issuer: &str, client_id: String) -> Result<(String, Self), String> {
        let issuer = issuer.trim_end_matches('/');
        validate_url(issuer)?;
        let discovery: Discovery = read_response(
            http()
                .get(format!("{issuer}/.well-known/openid-configuration"))
                .call()
                .map_err(|_| "OIDC discovery failed")?,
        )?;
        if discovery.issuer != issuer {
            return Err("OIDC issuer mismatch".into());
        }
        validate_url(&discovery.token_endpoint)?;
        let challenge: Challenge = read_response(form(
            &discovery.device_authorization_endpoint,
            &[
                ("client_id", &client_id),
                ("scope", "openid offline_access"),
            ],
        )?)?;
        validate_url(&challenge.verification_uri)?;
        if challenge.user_code.is_empty() || challenge.user_code.chars().any(char::is_control) {
            return Err("Invalid device user code".into());
        }
        eprintln!(
            "Visit {} and enter code {}",
            challenge.verification_uri, challenge.user_code
        );
        let deadline = Instant::now() + Duration::from_secs(challenge.expires_in.min(1800));
        let mut interval = challenge.interval.unwrap_or(5).max(1);
        loop {
            let wait = Duration::from_secs(interval);
            if wait >= deadline.saturating_duration_since(Instant::now()) {
                return Err("Device code expired".into());
            }
            std::thread::sleep(wait);
            let mut response = form(
                &discovery.token_endpoint,
                &[
                    ("client_id", &client_id),
                    ("device_code", &challenge.device_code),
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ],
            )?;
            if response.status() == 400 {
                let body: serde_json::Value = response
                    .body_mut()
                    .read_json()
                    .map_err(|_| "Invalid device response")?;
                match body["error"].as_str() {
                    Some("authorization_pending") => continue,
                    Some("slow_down") => {
                        interval += 5;
                        continue;
                    }
                    _ => return Err("Device authorization denied or expired".into()),
                }
            }
            let tokens: Tokens = read_response(response)?;
            return Ok((
                tokens.id_token,
                Self {
                    client_id,
                    endpoint: discovery.token_endpoint,
                    refresh_token: tokens.refresh_token,
                },
            ));
        }
    }

    pub(super) fn refresh(&mut self) -> Result<String, String> {
        let refresh = self
            .refresh_token
            .as_deref()
            .ok_or("No refresh token, run ket login again")?;
        let tokens: Tokens = read_response(form(
            &self.endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &self.client_id),
                ("refresh_token", refresh),
            ],
        )?)?;
        if tokens.refresh_token.is_some() {
            self.refresh_token = tokens.refresh_token;
        }
        Ok(tokens.id_token)
    }
}
