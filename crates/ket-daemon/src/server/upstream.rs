use super::state::EventHub;
use crate::remote::{validate_remote_http_url, RemoteAuth};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::sync::Weak;
use std::time::Duration;

pub(super) fn subscribe(
    hub: Weak<EventHub>,
    url: String,
    auth: impl Fn(&str) -> Result<Option<RemoteAuth>, String> + Send + 'static,
) -> Result<(), String> {
    validate_remote_http_url(&url, false)?;
    std::thread::Builder::new()
        .name("ket-origin".into())
        .spawn(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .timeout_connect(Some(Duration::from_secs(5)))
                .timeout_recv_response(Some(Duration::from_secs(10)))
                .timeout_recv_body(Some(Duration::from_secs(60)))
                .build()
                .into();
            let endpoint = format!("{url}/events");
            let mut cursor = None;
            let mut delay = 1;
            while hub.strong_count() > 0 {
                let before = cursor;
                if auth(&url)
                    .map_err(|_| ())
                    .and_then(|credentials| {
                        listen(&hub, &agent, &endpoint, credentials.as_ref(), &mut cursor)
                    })
                    .is_err()
                {
                    eprintln!("Origin event stream unavailable, retrying");
                }
                std::thread::sleep(Duration::from_secs(delay));
                delay = if cursor == before {
                    (delay * 2).min(30)
                } else {
                    1
                };
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn listen(
    hub: &Weak<EventHub>,
    agent: &ureq::Agent,
    endpoint: &str,
    auth: Option<&RemoteAuth>,
    cursor: &mut Option<u64>,
) -> Result<(), ()> {
    let mut req = agent.get(endpoint).header("Accept", "text/event-stream");
    if let Some(seq) = *cursor {
        req = req.header("Last-Event-ID", seq.to_string());
    }
    if let Some(auth) = auth {
        req = auth
            .apply_headers("GET", endpoint, &[], req)
            .map_err(|_| ())?;
    }
    let resp = req.call().map_err(|_| ())?;
    if resp.status() != 200 || resp.body().mime_type() != Some("text/event-stream") {
        return Err(());
    }
    let mut reader = BufReader::new(resp.into_body().into_reader());
    loop {
        let mut line = String::new();
        let len = (&mut reader)
            .take(1024 * 1024)
            .read_line(&mut line)
            .map_err(|_| ())?;
        if len == 0 || len >= 1024 * 1024 {
            return Err(());
        }
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let event: Value = serde_json::from_str(data).map_err(|_| ())?;
        let event_type = event["type"].as_str().unwrap_or_default();
        let payload = &event["payload"];
        if event_type == ket_core::event_types::STREAM_RESET {
            *cursor = payload["latestSeq"]
                .as_u64()
                .or_else(|| event["seq"].as_u64());
            let Some(hub) = hub.upgrade() else {
                return Ok(());
            };
            hub.publish(
                ket_core::event_types::STREAM_RESET,
                None,
                None,
                json!({
                    "remote": "origin",
                    "earliestAvailableSeq": payload["earliestAvailableSeq"],
                    "latestSeq": payload["latestSeq"],
                    "reason": payload["reason"],
                }),
            );
            continue;
        }
        *cursor = event["seq"].as_u64();
        let Some(hub) = hub.upgrade() else {
            return Ok(());
        };
        if let Some(frontier) = payload["frontier"]
            .as_str()
            .or_else(|| payload["frontierId"].as_str())
        {
            hub.publish(
                "upstream.frontier",
                event["actorId"].as_str().map(str::to_owned),
                ket_core::PatchCorrelation::from_args(&event).ok(),
                json!({"remote":"origin", "frontier":frontier, "seq":cursor}),
            );
        } else if event_type.starts_with("proposal.")
            || event_type.starts_with("finality.")
            || event_type.starts_with("security.")
            || event_type.starts_with("crl.")
        {
            hub.publish(
                event_type,
                event["actorId"].as_str().map(str::to_owned),
                ket_core::PatchCorrelation::from_args(&event).ok(),
                payload.clone(),
            );
        }
    }
}
