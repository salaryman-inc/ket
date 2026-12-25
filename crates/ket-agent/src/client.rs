use super::AgentSigner;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::time::Duration;
use ureq::Agent;

const SESSION: &str = "Mcp-Session-Id";
const PROTOCOL: &str = "MCP-Protocol-Version";

/// One authenticated Streamable HTTP session. Drop the client to terminate its event stream.
pub struct AgentClient {
    http: Agent,
    url: String,
    auth: String,
    signer: AgentSigner,
    session: Option<String>,
    version: String,
    listener: Option<Box<dyn Fn(Value) + Send>>,
}

impl std::fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentClient")
            .field("url", &self.url)
            .field("signer", &self.signer)
            .finish_non_exhaustive()
    }
}

impl AgentClient {
    /// Use the loopback origin from the daemon descriptor. Credentials must
    /// never follow redirects or pass through an ambient HTTP proxy.
    pub fn new(
        origin: &str,
        token: &str,
        signer: AgentSigner,
        notify: impl Fn(Value) + Send + 'static,
    ) -> Result<Self, String> {
        let origin = origin.trim_end_matches('/').trim_end_matches("/mcp");
        let port = origin
            .strip_prefix("http://127.0.0.1:")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or("Expected http://127.0.0.1:<port>")?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("Expected a daemon bearer token".into());
        }
        let config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_recv_response(Some(Duration::from_mins(2)))
            .build();
        Ok(Self {
            http: config.into(),
            url: format!("http://127.0.0.1:{port}/mcp"),
            auth: format!("Bearer {token}"),
            signer,
            session: None,
            version: String::new(),
            listener: Some(Box::new(notify)),
        })
    }

    /// Send JSON-RPC requests starting with initialize. Notifications return JSON null.
    pub fn request(&mut self, request: Value) -> Result<Value, String> {
        let init = request["method"] == "initialize";
        if init == self.session.is_some() {
            return Err("Expected one initialization per agent session".into());
        }
        let result = self.signer.forward(request, |message| {
            let mut post = self
                .http
                .post(&self.url)
                .header("Authorization", &self.auth)
                .header("Accept", "application/json, text/event-stream");
            if let Some(id) = &self.session {
                post = post.header(SESSION, id).header(PROTOCOL, &self.version);
            }
            let mut response = post.send_json(message).map_err(|e| e.to_string())?;
            if response.status() == 202 && message.get("id").is_none() {
                return Ok(Value::Null);
            }
            if response.status() != 200 {
                return Err(format!("Unexpected daemon response: {}", response.status()));
            }
            let rpc: Value = response
                .body_mut()
                .with_config()
                .limit(128 * 1024 * 1024)
                .read_json()
                .map_err(|e| e.to_string())?;
            if rpc["id"] != message["id"] || rpc["jsonrpc"] != "2.0" {
                return Err("Unexpected JSON-RPC response".into());
            }
            if init && rpc["error"].is_null() {
                self.version = rpc["result"]["protocolVersion"]
                    .as_str()
                    .ok_or("Missing protocol version")?
                    .into();
                self.session = Some(
                    response
                        .headers()
                        .get(SESSION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or("Missing MCP session ID")?
                        .to_owned(),
                );
            }
            Ok(rpc)
        })?;
        if init {
            if let Some(id) = &self.session {
                let stream = self
                    .http
                    .get(&self.url)
                    .header("Authorization", &self.auth)
                    .header("Accept", "text/event-stream")
                    .header(SESSION, id)
                    .header(PROTOCOL, &self.version)
                    .call()
                    .map_err(|e| e.to_string())?;
                if stream.status() != 200 {
                    return Err("Unable to open MCP event stream".into());
                }
                let notify = self
                    .listener
                    .take()
                    .ok_or("Missing notification callback")?;
                std::thread::spawn(move || {
                    let lines = BufReader::new(stream.into_body().into_reader()).lines();
                    for line in lines.map_while(Result::ok) {
                        if let Some(event) = line
                            .strip_prefix("data:")
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        {
                            if event["method"] == "notifications/resources/updated" {
                                notify(event);
                            }
                        }
                    }
                });
            }
        }
        Ok(result)
    }
}

impl Drop for AgentClient {
    fn drop(&mut self) {
        if let Some(id) = &self.session {
            let _ = self
                .http
                .delete(&self.url)
                .header("Authorization", &self.auth)
                .header(SESSION, id)
                .header(PROTOCOL, &self.version)
                .config()
                .timeout_global(Some(Duration::from_secs(2)))
                .build()
                .call();
        }
    }
}
